//! QUIC link establishment. TLS protects the carrier while the signed hello
//! authenticates the Tinect identity, so self-signed transport certificates do
//! not become an authorization mechanism.

mod counters;
mod endpoint;
mod error;
mod fec_link;
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod golden_tests;
mod handshake;
mod pmtu;
mod quicp;
mod underlay;

pub use counters::LinkMetrics;
pub use endpoint::LinkEndpoint;
pub use error::CarrierError;
pub use fec_link::FecReportHealth;
pub use underlay::{BareEndpoint, UnderlayOptions};

use self::{
    counters::LinkCounters,
    fec_link::{
        FEC_FEEDBACK_RETRY_INITIAL, FEC_FEEDBACK_RETRY_MAX, FEC_RECOVERY_PROBE_BATCH_SIZE,
        FEC_RECOVERY_PROBE_INTERVAL, FEC_TAIL_IDLE_DELAY, FEC_TAIL_RETRY_INITIAL,
        FEC_TAIL_RETRY_MAX, FecLink, RepairReceive, enqueue_bounded_fec_frames,
    },
    handshake::{Handshake, ReceiveId},
    pmtu::{BarePmtu, QuicCapacity},
    underlay::BareDatagram,
};
use crate::{
    identity::NodeId,
    physical::{PhysicalPayload, PhysicalSession},
    priority::{self, PriorityClass},
    topology::LinkStateAdvertisement,
};
use ed25519_dalek::VerifyingKey;
use quinn::Connection;
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;

pub const MAX_PENDING_TOPOLOGY_DELTAS: usize = 4096;
const CONTROL_STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) const FORWARD_QUEUE_CAPACITY: usize = 1024;

/// A Link-owned background operation.  The runtime owns spawning and joining
/// these futures so carrier workers cannot outlive daemon shutdown.
pub type LinkWorker = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityChangeReason {
    QuicDplpmtud,
    ProbeConfirmed,
    ProbeDecreased,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkCapacityChanged {
    pub link_instance: u64,
    /// Confirmed capacity in complete user IP bytes. Tinect and carrier
    /// headers have already been removed by the Link boundary.
    pub user_ip_capacity: u16,
    pub capacity_generation: u64,
    pub reason: CapacityChangeReason,
}

#[derive(Debug, Default)]
pub(super) struct TopologyDeltaOutbox {
    /// The newest Delta for every origin that changed after the active
    /// Snapshot was fixed. Keeping this per-Link makes an old epoch unable to
    /// leak pending work into a replacement Link.
    pending: BTreeMap<NodeId, LinkStateAdvertisement>,
}

impl TopologyDeltaOutbox {
    fn enqueue(&mut self, advertisements: Vec<LinkStateAdvertisement>) -> bool {
        let additional = advertisements
            .iter()
            .filter(|advertisement| !self.pending.contains_key(&advertisement.origin))
            .map(|advertisement| advertisement.origin)
            .collect::<HashSet<_>>()
            .len();
        if self.pending.len().saturating_add(additional) > MAX_PENDING_TOPOLOGY_DELTAS {
            return false;
        }
        for advertisement in advertisements {
            let replace = self
                .pending
                .get(&advertisement.origin)
                .is_none_or(|current| current.sequence <= advertisement.sequence);
            if replace {
                self.pending.insert(advertisement.origin, advertisement);
            }
        }
        true
    }

    fn take(&mut self) -> Vec<LinkStateAdvertisement> {
        std::mem::take(&mut self.pending).into_values().collect()
    }
}

/// Process-local monotonic clock used for lock-free link activity metrics.
pub(super) fn monotonic_millis() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn classify_quic_datagram_error(
    error: quinn::SendDatagramError,
    size: usize,
    limit: Option<usize>,
) -> CarrierError {
    match error {
        quinn::SendDatagramError::TooLarge => CarrierError::DatagramTooLarge {
            size,
            limit: limit.unwrap_or_else(|| size.saturating_sub(1)),
        },
        quinn::SendDatagramError::ConnectionLost(error) => CarrierError::Quinn(error),
        quinn::SendDatagramError::UnsupportedByPeer => {
            CarrierError::Protocol("QUIC DATAGRAM is not supported by the peer".into())
        }
        quinn::SendDatagramError::Disabled => {
            CarrierError::Protocol("QUIC DATAGRAM support is disabled".into())
        }
    }
}

pub struct Link {
    /// Local configuration name, used only for local status and link lookup.
    pub peer: String,
    /// Hash of the peer Ed25519 public key. This is the only peer identifier
    /// carried in protocol messages after the authenticated handshake.
    pub peer_identity: NodeId,
    /// The peer key proven by the handshake signature.
    pub peer_key: VerifyingKey,
    instance: u64,
    lifecycle_token: crate::link::LinkToken,
    carrier_healthy: AtomicBool,
    healthy: AtomicBool,
    connection: Connection,
    carrier: LinkCarrier,
    receive_id: ReceiveId,
    /// Stops the capacity workers when the Link is dropped.
    worker_cancel: CancellationToken,
    capacity_events: broadcast::Sender<LinkCapacityChanged>,
    counters: LinkCounters,
    fec: FecLink,
    fec_ready: AsyncMutex<VecDeque<Vec<u8>>>,
    physical: PhysicalSession,
    priority: priority::Gate,
    s0_stream_writers: Semaphore,
    s1_stream_writers: Semaphore,
    recovery_stream_writers: Semaphore,
    topology_inbound_synced: AtomicBool,
    topology_outbound_acked: AtomicBool,
    topology_delta_outbox: AsyncMutex<TopologyDeltaOutbox>,
    last_tx_millis: AtomicU64,
    last_rx_millis: AtomicU64,
    /// Log at most one high-rate data-plane rejection per link per second.
    /// Counters retain every event for diagnostics without turning a malformed
    /// or stale packet burst into synchronous log I/O.
    last_dataplane_warning_second: AtomicU64,
    /// Bounded single-consumer Forward queue.  A Link has exactly one data
    /// plane owner (legacy bridge, relay, or secure dispatcher), so a fanout
    /// queue would make packet ownership depend on subscriber timing.
    forward_payloads: mpsc::Sender<Vec<u8>>,
    forward_receiver: AsyncMutex<Option<mpsc::Receiver<Vec<u8>>>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.lifecycle_token.revoke();
        self.worker_cancel.cancel();
        // Unroute the receive id before the field drop releases it for reuse.
        if let LinkCarrier::BareUdp { socket, .. } = &self.carrier {
            socket.unregister_receive_id(self.receive_id.get());
        }
    }
}

enum LinkCarrier {
    Quic {
        capacity: QuicCapacity,
    },
    BareUdp {
        socket: Arc<BareEndpoint>,
        remote: SocketAddr,
        destination_receive_id: u32,
        receiver: AsyncMutex<mpsc::Receiver<BareDatagram>>,
        pmtu: BarePmtu,
    },
}

impl LinkCarrier {
    /// Route the handshake's local receive id on the shared bare socket.
    fn bare(
        socket: Arc<BareEndpoint>,
        remote: SocketAddr,
        handshake: &Handshake,
        target_upper: u16,
    ) -> Result<Self, CarrierError> {
        let receiver = socket.register_receive_id(handshake.local_receive_id.get())?;
        Ok(Self::BareUdp {
            socket,
            remote,
            destination_receive_id: handshake.remote_receive_id,
            receiver: AsyncMutex::new(receiver),
            pmtu: BarePmtu::new(target_upper),
        })
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod topology_outbox_tests {
    use super::*;

    fn advertisement(origin: u128, sequence: u64) -> LinkStateAdvertisement {
        LinkStateAdvertisement {
            origin: NodeId::from_bytes(origin.to_be_bytes()),
            sequence,
            expires_at: 1,
            neighbors: Vec::new(),
            public_key: crate::test_support::verifying_key("unsigned"),
            signature: ed25519_dalek::Signature::from_bytes(&[0; 64]),
        }
    }

    #[test]
    fn topology_delta_outbox_coalesces_per_origin() {
        let mut outbox = TopologyDeltaOutbox::default();
        assert!(outbox.enqueue(vec![advertisement(1, 1), advertisement(2, 4)]));
        assert!(outbox.enqueue(vec![advertisement(1, 3), advertisement(2, 2)]));
        let pending = outbox.take();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].sequence, 3);
        assert_eq!(pending[1].sequence, 4);
        assert!(outbox.take().is_empty());
    }

    #[test]
    fn topology_delta_outbox_rejects_at_capacity_and_keeps_newest_per_origin() {
        let mut outbox = TopologyDeltaOutbox::default();
        for index in 0..MAX_PENDING_TOPOLOGY_DELTAS {
            assert!(outbox.enqueue(vec![advertisement(index as u128, 1)]));
        }
        // At capacity a brand-new origin must be rejected so the caller can
        // enter SnapshotRequired instead of silently losing the change.
        assert!(!outbox.enqueue(vec![advertisement(u128::MAX, 1)]));
        // A known origin is still coalesced to its newest sequence.
        assert!(outbox.enqueue(vec![advertisement(0, 2)]));
        let pending = outbox.take();
        assert_eq!(pending.len(), MAX_PENDING_TOPOLOGY_DELTAS);
        assert!(pending.iter().any(|advertisement| advertisement.origin
            == NodeId::from_bytes([0; 16])
            && advertisement.sequence == 2));
        assert!(outbox.take().is_empty());
    }
}

impl Link {
    fn new(
        peer: String,
        connection: Connection,
        carrier: LinkCarrier,
        handshake: Handshake,
    ) -> Self {
        let (forward_payloads, forward_receiver) = mpsc::channel(FORWARD_QUEUE_CAPACITY);
        let (capacity_events, _) = broadcast::channel(128);
        Self {
            peer,
            peer_identity: handshake.peer_identity,
            peer_key: handshake.peer_key,
            instance: next_instance(),
            lifecycle_token: crate::link::LinkToken::default(),
            carrier_healthy: AtomicBool::new(false),
            healthy: AtomicBool::new(false),
            connection,
            carrier,
            receive_id: handshake.local_receive_id,
            worker_cancel: CancellationToken::new(),
            capacity_events,
            counters: LinkCounters::default(),
            fec: FecLink::new(handshake.repair_rate),
            fec_ready: AsyncMutex::new(VecDeque::new()),
            physical: handshake.physical,
            priority: handshake.priority,
            s0_stream_writers: Semaphore::new(8),
            s1_stream_writers: Semaphore::new(32),
            recovery_stream_writers: Semaphore::new(1),
            topology_inbound_synced: AtomicBool::new(false),
            topology_outbound_acked: AtomicBool::new(false),
            topology_delta_outbox: AsyncMutex::new(TopologyDeltaOutbox::default()),
            last_tx_millis: AtomicU64::new(monotonic_millis()),
            last_rx_millis: AtomicU64::new(monotonic_millis()),
            last_dataplane_warning_second: AtomicU64::new(u64::MAX),
            forward_payloads,
            forward_receiver: AsyncMutex::new(Some(forward_receiver)),
        }
    }

    pub fn instance(&self) -> u64 {
        self.instance
    }
    pub fn lifecycle_token(&self) -> crate::link::LinkToken {
        self.lifecycle_token.clone()
    }
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }
    pub fn set_healthy(&self, healthy: bool) {
        self.carrier_healthy.store(healthy, Ordering::Release);
        self.refresh_health();
    }
    fn refresh_health(&self) {
        let healthy = self.carrier_healthy.load(Ordering::Acquire) && !self.fec.is_data_degraded();
        self.healthy.store(healthy, Ordering::Release);
    }
    pub fn fec_enabled(&self) -> bool {
        self.fec.enabled
    }
    pub fn fec_repair_rate_milli(&self) -> u16 {
        self.fec.sender.lock().rate_milli()
    }
    pub fn take_fec_report(&self) -> Option<crate::fec::FecReport> {
        if self.fec.enabled {
            self.fec.take_report()
        } else {
            None
        }
    }
    pub fn requeue_fec_report(&self, report: crate::fec::FecReport) {
        if self.fec.enabled {
            self.fec.requeue_report(report);
        }
    }

    pub fn take_fec_feedback_worker(self: &Arc<Self>) -> Option<LinkWorker> {
        if !self.fec.enabled || self.fec.feedback_started.swap(true, Ordering::AcqRel) {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(Box::pin(async move {
            let mut retry_delay = FEC_FEEDBACK_RETRY_INITIAL;
            loop {
                let Some(link) = weak.upgrade() else {
                    return;
                };
                if let Some(report) = link.take_fec_report() {
                    let result = tokio::time::timeout(
                        FEC_FEEDBACK_RETRY_MAX,
                        link.send_control(&crate::control::ControlMessage::FecReport(report)),
                    )
                    .await;
                    if matches!(result, Ok(Ok(()))) {
                        link.counters.fec_feedback_sent.inc();
                        retry_delay = FEC_FEEDBACK_RETRY_INITIAL;
                        continue;
                    }
                    link.counters.fec_feedback_retries.inc();
                    link.requeue_fec_report(report);
                    let delay = retry_delay;
                    retry_delay = retry_delay
                        .checked_mul(2)
                        .unwrap_or(FEC_FEEDBACK_RETRY_MAX)
                        .min(FEC_FEEDBACK_RETRY_MAX);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = link.connection.closed() => return,
                    }
                    continue;
                }
                tokio::select! {
                    _ = link.fec.feedback_notified().notified() => {}
                    _ = link.connection.closed() => return,
                }
            }
        }))
    }

    pub fn take_fec_recovery_worker(self: &Arc<Self>) -> Option<LinkWorker> {
        if !self.fec.enabled || self.fec.recovery_started.swap(true, Ordering::AcqRel) {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(Box::pin(async move {
            loop {
                let Some(link) = weak.upgrade() else {
                    return;
                };
                if !link.fec.is_data_degraded() {
                    tokio::select! {
                        _ = link.fec.recovery_notified().notified() => {}
                        _ = link.connection.closed() => return,
                    }
                    continue;
                }
                if let Err(error) = link.send_fec_recovery_probe_batch() {
                    if matches!(
                        &error,
                        CarrierError::EndpointClosed | CarrierError::Quinn(_)
                    ) {
                        return;
                    }
                    tracing::debug!(
                        peer_name = %link.peer,
                        peer_identity = %link.peer_identity,
                        error = %error,
                        "FEC recovery probe batch was not fully sent"
                    );
                }
                tokio::select! {
                    _ = tokio::time::sleep(FEC_RECOVERY_PROBE_INTERVAL) => {}
                    _ = link.fec.recovery_notified().notified() => {}
                    _ = link.connection.closed() => return,
                }
            }
        }))
    }

    pub fn take_fec_tail_worker(self: &Arc<Self>) -> Option<LinkWorker> {
        if !self.fec.enabled || self.fec.tail_started.swap(true, Ordering::AcqRel) {
            return None;
        }
        let weak = Arc::downgrade(self);
        Some(Box::pin(async move {
            let mut retry_delay = FEC_TAIL_RETRY_INITIAL;
            loop {
                let Some(link) = weak.upgrade() else {
                    return;
                };
                let notified = link.fec.tail_notified().notified();
                if !link.fec.tail_pending.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = notified => {}
                        _ = link.connection.closed() => return,
                    }
                    continue;
                }

                let generation = link.fec.tail_generation.load(Ordering::Acquire);
                let elapsed = Duration::from_millis(
                    monotonic_millis()
                        .saturating_sub(link.fec.last_source_millis.load(Ordering::Acquire)),
                );
                let remaining = FEC_TAIL_IDLE_DELAY.saturating_sub(elapsed);
                let result = tokio::select! {
                    _ = notified => None,
                    _ = tokio::time::sleep(remaining) => {
                        (link.fec.tail_generation.load(Ordering::Acquire) == generation
                            && link.fec.tail_due())
                            .then(|| link.send_fec_tail())
                    }
                    _ = link.connection.closed() => return,
                };
                if let Some(result) = result {
                    match result {
                        Ok(()) => {
                            if link.fec.tail_pending.load(Ordering::Acquire) {
                                let delay = retry_delay;
                                retry_delay = retry_delay
                                    .checked_mul(2)
                                    .unwrap_or(FEC_TAIL_RETRY_MAX)
                                    .min(FEC_TAIL_RETRY_MAX);
                                tokio::select! {
                                    _ = tokio::time::sleep(delay) => {}
                                    _ = link.fec.tail_notified().notified() => {}
                                    _ = link.connection.closed() => return,
                                }
                            } else {
                                retry_delay = FEC_TAIL_RETRY_INITIAL;
                            }
                        }
                        Err(error) => {
                            tracing::debug!(
                                peer_name = %link.peer,
                                peer_identity = %link.peer_identity,
                                error = %error,
                                "FEC tail repair worker stopped"
                            );
                            return;
                        }
                    }
                }
            }
        }))
    }

    fn send_fec_tail(&self) -> Result<(), CarrierError> {
        self.fec.send_tail_batch(|repair| {
            self.send_physical(PhysicalPayload::FecRepair {
                transmission_sequence: repair.transmission_sequence,
                rid: repair.rid,
                first_esi: repair.first_esi,
                symbol_count: repair.symbol_count,
                vector: repair.vector,
            })
        })
    }

    fn send_fec_source_batch(&self, frame: &[u8]) -> Result<(), CarrierError> {
        self.fec.send_source_batch(
            frame,
            |source| {
                self.send_physical(PhysicalPayload::FecSource {
                    transmission_sequence: source.transmission_sequence,
                    esi: source.esi,
                    frame: source.frame,
                })
            },
            |repair| {
                self.send_physical(PhysicalPayload::FecRepair {
                    transmission_sequence: repair.transmission_sequence,
                    rid: repair.rid,
                    first_esi: repair.first_esi,
                    symbol_count: repair.symbol_count,
                    vector: repair.vector,
                })
            },
        )
    }

    fn send_fec_recovery_probe_batch(&self) -> Result<(), CarrierError> {
        let frame = crate::fec::recovery_probe_frame();
        for _ in 0..FEC_RECOVERY_PROBE_BATCH_SIZE {
            self.send_fec_source_batch(&frame)?;
        }
        Ok(())
    }
    pub fn apply_fec_report(&self, report: crate::fec::FecReport) -> FecReportHealth {
        if !self.fec.enabled {
            return FecReportHealth::Unchanged;
        }
        let health = self.fec.apply_report(report);
        if !matches!(health, FecReportHealth::Unchanged) {
            self.refresh_health();
        }
        health
    }
    /// A Link becomes eligible for topology-derived routing only after the
    /// current epoch has completed both directions of RFC-0016's initial
    /// Snapshot exchange.
    pub fn topology_ready(&self) -> bool {
        self.topology_inbound_synced.load(Ordering::Acquire)
            && self.topology_outbound_acked.load(Ordering::Acquire)
    }
    pub fn mark_topology_snapshot_received(&self) -> bool {
        self.topology_inbound_synced.store(true, Ordering::Release);
        self.topology_ready()
    }
    pub fn mark_topology_snapshot_acknowledged(&self) -> bool {
        self.topology_outbound_acked.store(true, Ordering::Release);
        self.topology_ready()
    }
    pub fn mark_topology_inbound_unsynchronized(&self) {
        self.topology_inbound_synced.store(false, Ordering::Release);
    }
    pub fn mark_topology_outbound_unsynchronized(&self) {
        self.topology_outbound_acked.store(false, Ordering::Release);
    }
    pub fn mark_topology_unsynchronized(&self) {
        self.mark_topology_inbound_unsynchronized();
        self.mark_topology_outbound_unsynchronized();
    }
    /// Queue only the newest LSA for each origin while this Link is
    /// synchronizing. The control handler flushes it after TopologyReady, so
    /// a Delta can never overtake the Snapshot that must establish the epoch.
    pub async fn queue_topology_deltas(&self, advertisements: Vec<LinkStateAdvertisement>) -> bool {
        self.topology_delta_outbox
            .lock()
            .await
            .enqueue(advertisements)
    }
    pub async fn take_topology_deltas(&self) -> Vec<LinkStateAdvertisement> {
        self.topology_delta_outbox.lock().await.take()
    }
    pub async fn clear_topology_deltas(&self) {
        self.topology_delta_outbox.lock().await.take();
    }
    fn send_datagram(&self, payload: Vec<u8>) -> Result<(), CarrierError> {
        let bytes = payload.len() as u64;
        let size = payload.len();
        let limit = self.max_datagram_size();
        if let Some(limit) = limit
            && size > limit
        {
            self.counters.datagram_wire_oversize.inc();
            return Err(CarrierError::DatagramTooLarge { size, limit });
        }
        let result = self
            .connection
            .send_datagram(payload.into())
            .map_err(|error| {
                classify_quic_datagram_error(error, size, self.max_datagram_size().or(limit))
            });
        if matches!(result, Err(CarrierError::DatagramTooLarge { .. })) {
            self.counters.datagram_wire_oversize.inc();
        }
        if let Err(error) = result {
            self.counters.tx_errors.inc();
            return Err(error);
        }
        self.counters.tx_datagrams.inc();
        self.counters.tx_bytes.add(bytes);
        Ok(())
    }

    /// Returns the carrier-local payload capacity for one sealed Physical
    /// frame. For full QUIC this is Quinn's application DATAGRAM limit (not
    /// its DPLPMTUD path-payload limit); for bare UDP it is the Physical-frame
    /// limit after removing the receive-id header. The caller still adds the
    /// receive-id when checking bare wire length.
    pub fn max_datagram_size(&self) -> Option<usize> {
        match &self.carrier {
            LinkCarrier::Quic { .. } => self.connection.max_datagram_size(),
            LinkCarrier::BareUdp { pmtu, .. } => {
                Some(pmtu.capacity.load(Ordering::Relaxed) as usize)
            }
        }
    }

    pub async fn recv_datagram(&self) -> Result<impl AsRef<[u8]>, CarrierError> {
        // Quinn already returns an owned `Bytes`. Keep that ownership through
        // physical AEAD parsing instead of copying every DATAGRAM into a new
        // Vec before the frame is authenticated.
        let packet = self.connection.read_datagram().await?;
        self.counters.rx_datagrams.inc();
        self.counters.rx_bytes.add(packet.len() as u64);
        Ok(packet)
    }
    /// Seal and transmit a versioned physical-link payload. All overlay
    /// DATAGRAM users must use this rather than raw QUIC DATAGRAMs.
    pub fn send_physical(&self, payload: PhysicalPayload) -> Result<(), CarrierError> {
        if let PhysicalPayload::Forward(frame) = &payload {
            return self.send_forward(frame);
        }
        if matches!(
            &payload,
            PhysicalPayload::FecSource { .. } | PhysicalPayload::FecRepair { .. }
        ) && !self.fec.enabled
        {
            return Err(CarrierError::Protocol(
                "FEC payload on a Link without negotiated FEC".into(),
            ));
        }
        // Perform a side-effect-free size check before priority admission,
        // sealing, and PhysicalSession sequence allocation.  The check is
        // intentionally repeated after sealing below: PMTU can change between
        // these two operations, and the final carrier check is authoritative.
        match self.preflight_wire_size(&payload) {
            Ok(()) => {}
            Err(error @ CarrierError::DatagramTooLarge { .. }) => {
                self.counters.datagram_wire_oversize.inc();
                return Err(error);
            }
            Err(error) => return Err(error),
        }
        let class = match payload {
            PhysicalPayload::Probe { .. } | PhysicalPayload::ProbeAck { .. } => PriorityClass::D0,
            PhysicalPayload::Keepalive => PriorityClass::D1,
            PhysicalPayload::FecSource { .. }
            | PhysicalPayload::FecRepair { .. }
            | PhysicalPayload::Forward(_) => PriorityClass::D2,
        };
        if !self.priority.try_admit_datagram(class) {
            self.counters.tx_queue_drops.inc();
            self.counters.datagram_admission_rejections.inc();
            return Err(CarrierError::AdmissionRejected);
        }
        let frame = self
            .physical
            .seal(&payload)
            .map_err(|e| CarrierError::Protocol(e.to_string()))?;
        match &self.carrier {
            LinkCarrier::Quic { .. } => self.send_datagram(frame)?,
            LinkCarrier::BareUdp {
                socket,
                remote,
                destination_receive_id,
                pmtu,
                ..
            } => {
                let mut wire = Vec::with_capacity(frame.len() + 4);
                wire.push(frame[0]);
                wire.extend_from_slice(&destination_receive_id.to_be_bytes());
                wire.extend_from_slice(&frame[1..]);
                let wire_limit = match &payload {
                    PhysicalPayload::Probe { target_len, .. } => {
                        pmtu.check_probe(*target_len, wire.len())?;
                        usize::from(pmtu.target_upper)
                    }
                    _ => self
                        .max_datagram_size()
                        .map(|size| size.saturating_add(4))
                        .unwrap_or(usize::MAX),
                };
                if wire.len() > wire_limit {
                    self.counters.datagram_wire_oversize.inc();
                    return Err(CarrierError::DatagramTooLarge {
                        size: wire.len(),
                        limit: wire_limit,
                    });
                }
                match socket.send(*remote, &wire) {
                    Ok(_) => {}
                    Err(CarrierError::LocalIo(errno)) if is_local_oversize_errno(errno) => {
                        self.counters.datagram_wire_oversize.inc();
                        return Err(CarrierError::DatagramTooLarge {
                            size: wire.len(),
                            limit: self
                                .max_datagram_size()
                                .map(|size| size.saturating_add(4))
                                .unwrap_or(usize::MAX),
                        });
                    }
                    Err(CarrierError::Protocol(message)) if is_local_oversize_message(&message) => {
                        self.counters.datagram_wire_oversize.inc();
                        return Err(CarrierError::DatagramTooLarge {
                            size: wire.len(),
                            limit: self
                                .max_datagram_size()
                                .map(|size| size.saturating_add(4))
                                .unwrap_or(usize::MAX),
                        });
                    }
                    Err(CarrierError::LocalIo(errno)) if is_local_backpressure_errno(errno) => {
                        return Err(CarrierError::AdmissionRejected);
                    }
                    Err(error) => return Err(error),
                }

                self.counters.tx_datagrams.inc();
                self.counters.tx_bytes.add(wire.len() as u64);
            }
        }
        self.last_tx_millis
            .store(monotonic_millis(), Ordering::Relaxed);
        if matches!(&payload, PhysicalPayload::FecRepair { .. }) {
            self.counters.fec_tx_repairs.inc();
        }
        Ok(())
    }

    fn preflight_wire_size(&self, payload: &PhysicalPayload) -> Result<(), CarrierError> {
        let physical_len = payload
            .wire_len()
            .map_err(|error| CarrierError::Protocol(error.to_string()))?;
        let wire_limit = match (&self.carrier, payload) {
            (LinkCarrier::Quic { .. }, _) => self.max_datagram_size().unwrap_or(usize::MAX),
            (LinkCarrier::BareUdp { pmtu, .. }, PhysicalPayload::Probe { target_len, .. }) => {
                pmtu.check_probe(*target_len, physical_len.saturating_add(4))?;
                usize::from(pmtu.target_upper)
            }
            (LinkCarrier::BareUdp { .. }, _) => self
                .max_datagram_size()
                .map(|size| size.saturating_add(4))
                .unwrap_or(usize::MAX),
        };
        let wire_len = if matches!(self.carrier, LinkCarrier::BareUdp { .. }) {
            physical_len.saturating_add(4)
        } else {
            physical_len
        };
        if wire_len > wire_limit {
            return Err(CarrierError::DatagramTooLarge {
                size: wire_len,
                limit: wire_limit,
            });
        }
        Ok(())
    }

    async fn enqueue_fec_frames(&self, frames: impl IntoIterator<Item = Vec<u8>>) {
        let dropped = {
            let mut queue = self.fec_ready.lock().await;
            enqueue_bounded_fec_frames(&mut queue, frames)
        };
        if dropped != 0 {
            self.record_forward_queue_drop(dropped as u64);
        }
    }

    /// Receive and authenticate one physical payload. Invalid frames are
    /// dropped and never refresh link liveness; only a carrier failure is
    /// returned to the caller so a forged frame cannot stop its receiver.
    pub async fn recv_physical(&self) -> Result<PhysicalPayload, CarrierError> {
        loop {
            if let Some(frame) = self.fec_ready.lock().await.pop_front() {
                return Ok(PhysicalPayload::Forward(frame));
            }
            let (opened, bare) = match &self.carrier {
                LinkCarrier::Quic { .. } => {
                    // Quinn returns an owned Bytes buffer. Authenticate it
                    // directly instead of copying it into a Vec before
                    // PhysicalSession reconstructs the forward frame.
                    let frame = self.recv_datagram().await?;
                    (self.physical.open(frame.as_ref()), None)
                }
                LinkCarrier::BareUdp {
                    remote,
                    receiver,
                    pmtu,
                    ..
                } => {
                    let mut receiver = receiver.lock().await;
                    let datagram = tokio::select! {
                        _ = self.connection.closed() => return Err(CarrierError::EndpointClosed),
                        datagram = receiver.recv() => {
                            datagram.ok_or(CarrierError::EndpointClosed)?
                        }
                    };
                    if datagram.source != *remote || datagram.frame.len() < 5 {
                        continue;
                    }
                    let wire_len = datagram.frame.len();
                    let mut frame = Vec::with_capacity(datagram.frame.len() - 4);
                    frame.push(datagram.frame[0]);
                    frame.extend_from_slice(&datagram.frame[5..]);
                    self.counters.rx_datagrams.inc();
                    self.counters.rx_bytes.add(datagram.frame.len() as u64);
                    (self.physical.open(&frame), Some((pmtu, wire_len)))
                }
            };
            match opened {
                Ok(payload) => {
                    // Every authenticated physical payload proves that the
                    // carrier is alive, including PMTU probes and their
                    // acknowledgements.  PMTU probing is periodic and can
                    // legitimately suppress the ordinary Keepalive sender;
                    // excluding these forms here would therefore make two
                    // otherwise healthy links self-expire at the idle
                    // deadline while they are actively probing.
                    self.last_rx_millis
                        .store(monotonic_millis(), Ordering::Relaxed);
                    match &payload {
                        PhysicalPayload::Probe {
                            probe_id,
                            target_len,
                            ..
                        } => {
                            if let Some((pmtu, wire_len)) = bare
                                && pmtu.check_probe(*target_len, wire_len).is_ok()
                            {
                                match self.send_physical(PhysicalPayload::ProbeAck {
                                    probe_id: *probe_id,
                                    target_len: *target_len,
                                }) {
                                    Ok(()) | Err(CarrierError::AdmissionRejected) => {
                                        // A D0 admission miss is local, transient backpressure.
                                        // Dropping this acknowledgement lets the probing peer retry;
                                        // it must not stop the sole physical receiver for this Link.
                                    }
                                    Err(error) => return Err(error),
                                }
                            }
                            continue;
                        }
                        PhysicalPayload::ProbeAck {
                            probe_id,
                            target_len,
                        } => {
                            if let Some((pmtu, _)) = bare {
                                pmtu.acknowledge(*probe_id, *target_len);
                            }
                            continue;
                        }
                        PhysicalPayload::FecSource {
                            transmission_sequence,
                            esi,
                            frame,
                        } => {
                            if !self.fec.enabled {
                                self.counters.fec_invalid.inc();
                                continue;
                            }
                            match self.fec.receive_source(*transmission_sequence, *esi, frame) {
                                Ok(delivery) => {
                                    self.counters.record_fec_delivery(&delivery);
                                    self.counters.fec_reordered.set(self.fec.reordered());
                                    self.enqueue_fec_frames(
                                        delivery.frames.into_iter().map(|item| item.frame),
                                    )
                                    .await;
                                }
                                Err(_) => {
                                    self.counters.fec_invalid.inc();
                                }
                            }
                            if let Some(frame) = self.fec_ready.lock().await.pop_front() {
                                return Ok(PhysicalPayload::Forward(frame));
                            }
                            continue;
                        }
                        PhysicalPayload::FecRepair {
                            transmission_sequence,
                            rid,
                            first_esi,
                            symbol_count,
                            vector,
                        } => {
                            if !self.fec.enabled {
                                self.counters.fec_invalid.inc();
                                continue;
                            }
                            self.counters.fec_rx_repairs.inc();
                            match self.fec.receive_repair(
                                *transmission_sequence,
                                *rid,
                                *first_esi,
                                *symbol_count,
                                vector,
                            ) {
                                Ok(RepairReceive::Accepted(delivery)) => {
                                    self.counters.record_fec_delivery(&delivery);
                                    self.counters.fec_reordered.set(self.fec.reordered());
                                    self.enqueue_fec_frames(
                                        delivery.frames.into_iter().map(|item| item.frame),
                                    )
                                    .await;
                                }
                                Ok(RepairReceive::Discarded) => {
                                    self.counters.fec_discarded.inc();
                                    self.counters.fec_reordered.set(self.fec.reordered());
                                }
                                Ok(RepairReceive::RateLimited) => {
                                    self.counters.fec_rate_limited.inc();
                                    self.counters.fec_reordered.set(self.fec.reordered());
                                }
                                Err(_) => {
                                    self.counters.fec_invalid.inc();
                                }
                            }
                            if let Some(frame) = self.fec_ready.lock().await.pop_front() {
                                return Ok(PhysicalPayload::Forward(frame));
                            }
                            continue;
                        }
                        _ => {}
                    }
                    return Ok(payload);
                }
                Err(error) => {
                    if self.should_log_dataplane_warning() {
                        tracing::warn!(
                            peer_name = %self.peer,
                            peer_identity = %self.peer_identity,
                            error = %error,
                            "physical payload rejected (further rejections are rate-limited)"
                        );
                    }
                }
            }
        }
    }

    /// Seal and transmit an existing end-to-end encrypted forward frame.
    ///
    /// The caller retains ownership, which is important for sender retries and
    /// broadcast subscribers: physical forwarding never needs a separate
    /// owned copy of the input frame.
    pub fn send_forward(&self, frame: &[u8]) -> Result<(), CarrierError> {
        if self.fec.enabled {
            return self.send_fec_source_batch(frame);
        }
        let physical_len = crate::physical::FORWARD_OVERHEAD.saturating_add(frame.len());
        if frame.len() < crate::crypto::FRAME_OVERHEAD {
            return Err(CarrierError::Protocol(
                "physical payload is truncated".into(),
            ));
        }
        let wire_len = if matches!(self.carrier, LinkCarrier::BareUdp { .. }) {
            physical_len.saturating_add(4)
        } else {
            physical_len
        };
        let wire_limit = self
            .max_datagram_size()
            .map(|size| {
                if matches!(self.carrier, LinkCarrier::BareUdp { .. }) {
                    size.saturating_add(4)
                } else {
                    size
                }
            })
            .unwrap_or(usize::MAX);
        if wire_len > wire_limit {
            self.counters.datagram_wire_oversize.inc();
            return Err(CarrierError::DatagramTooLarge {
                size: wire_len,
                limit: wire_limit,
            });
        }
        if !self.priority.try_admit_datagram(PriorityClass::D2) {
            self.counters.tx_queue_drops.inc();
            self.counters.datagram_admission_rejections.inc();
            return Err(CarrierError::AdmissionRejected);
        }
        let frame = self
            .physical
            .seal_forward(frame)
            .map_err(|e| CarrierError::Protocol(e.to_string()))?;
        let sent = match &self.carrier {
            LinkCarrier::Quic { .. } => self.send_datagram(frame),
            LinkCarrier::BareUdp {
                socket,
                remote,
                destination_receive_id,
                ..
            } => {
                let mut wire = Vec::with_capacity(frame.len() + 4);
                wire.push(frame[0]);
                wire.extend_from_slice(&destination_receive_id.to_be_bytes());
                wire.extend_from_slice(&frame[1..]);
                match socket.send(*remote, &wire) {
                    Ok(_) => {
                        self.counters.tx_datagrams.inc();
                        self.counters.tx_bytes.add(wire.len() as u64);
                        Ok(())
                    }
                    Err(CarrierError::LocalIo(errno)) if is_local_oversize_errno(errno) => {
                        self.counters.datagram_wire_oversize.inc();
                        Err(CarrierError::DatagramTooLarge {
                            size: wire.len(),
                            limit: wire_limit,
                        })
                    }
                    Err(CarrierError::Protocol(message)) if is_local_oversize_message(&message) => {
                        self.counters.datagram_wire_oversize.inc();
                        Err(CarrierError::DatagramTooLarge {
                            size: wire.len(),
                            limit: wire_limit,
                        })
                    }
                    Err(CarrierError::LocalIo(errno)) if is_local_backpressure_errno(errno) => {
                        Err(CarrierError::AdmissionRejected)
                    }
                    Err(error) => Err(error),
                }
            }
        };
        if sent.is_ok() {
            self.last_tx_millis
                .store(monotonic_millis(), Ordering::Relaxed);
        }
        sent
    }
    /// Claim the sole Forward consumer for this Link. The physical receiver
    /// starts immediately after authentication, but data-plane ownership is
    /// explicit and cannot accidentally become a broadcast fanout.
    pub async fn take_forward_receiver(&self) -> Option<mpsc::Receiver<Vec<u8>>> {
        self.forward_receiver.lock().await.take()
    }
    pub fn publish_forward(&self, frame: Vec<u8>) {
        if self.forward_payloads.try_send(frame).is_err() {
            self.record_forward_queue_drop(1);
        }
    }
    /// Record payloads skipped by a bounded forward subscriber queue.
    pub fn record_forward_queue_drop(&self, skipped: u64) {
        self.counters.forward_queue_drops.add(skipped);
    }
    pub fn tx_idle_for(&self) -> Duration {
        Duration::from_millis(
            monotonic_millis().saturating_sub(self.last_tx_millis.load(Ordering::Relaxed)),
        )
    }
    pub fn rx_idle_for(&self) -> Duration {
        Duration::from_millis(
            monotonic_millis().saturating_sub(self.last_rx_millis.load(Ordering::Relaxed)),
        )
    }

    pub fn should_log_dataplane_warning(&self) -> bool {
        let now = monotonic_millis() / 1_000;
        let mut previous = self.last_dataplane_warning_second.load(Ordering::Relaxed);
        loop {
            if previous == now {
                return false;
            }
            match self.last_dataplane_warning_second.compare_exchange_weak(
                previous,
                now,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(observed) => previous = observed,
            }
        }
    }
    pub fn metrics(&self) -> LinkMetrics {
        let (fec_loss_ppm, fec_loss_samples) = self.fec.loss_metrics();
        LinkMetrics {
            datagram_max_size: self.max_datagram_size().unwrap_or_default() as u64,
            fec_enabled: self.fec.enabled,
            fec_repair_rate_milli: self.fec_repair_rate_milli(),
            fec_loss_ppm,
            fec_loss_samples,
            ..self.counters.snapshot()
        }
    }
    pub async fn send_control(
        &self,
        message: &crate::control::ControlMessage,
    ) -> Result<(), CarrierError> {
        let class = match message {
            crate::control::ControlMessage::TopologySync { .. }
            | crate::control::ControlMessage::TopologySyncAck { .. }
            | crate::control::ControlMessage::TopologySyncRequest { .. } => PriorityClass::S1,
            _ => PriorityClass::S0,
        };
        let encoded = message
            .encode()
            .map_err(|e| CarrierError::Protocol(e.to_string()))?;
        let admitted = tokio::select! {
            admitted = self.priority.admit_stream(class, encoded.len()) => admitted,
            _ = self.connection.closed() => return Err(CarrierError::EndpointClosed),
        };
        if !admitted {
            self.counters.stream_admission_rejections.inc();
            return Err(CarrierError::AdmissionRejected);
        }
        let recovery = matches!(
            message,
            crate::control::ControlMessage::TopologySyncAck { .. }
                | crate::control::ControlMessage::TopologySyncRequest { .. }
        );
        let semaphore = if recovery {
            &self.recovery_stream_writers
        } else if matches!(class, PriorityClass::S0) {
            &self.s0_stream_writers
        } else {
            &self.s1_stream_writers
        };
        // The RFC-0017 gate has already handed this message to the selected
        // writer class.  Waiting for that class's bounded writer slot is
        // therefore control-plane backpressure, not a reason to drop S0 or
        // S1.  Cancellation by connection close keeps a Link replacement
        // from leaving a sender parked on a superseded connection forever.
        let _writer = tokio::select! {
            writer = semaphore.acquire() => {
                writer.map_err(|_| CarrierError::EndpointClosed)?
            }
            _ = self.connection.closed() => return Err(CarrierError::EndpointClosed),
        };
        match tokio::time::timeout(CONTROL_STREAM_SEND_TIMEOUT, async {
            tokio::select! {
                result = async {
                    let mut stream = self
                        .connection
                        .open_uni()
                        .await
                        .map_err(|e| CarrierError::Protocol(e.to_string()))?;
                    write_bytes(&mut stream, &encoded).await
                } => result,
                _ = self.connection.closed() => Err(CarrierError::EndpointClosed),
            }
        })
        .await
        {
            Ok(result) => result,
            Err(_) => {
                // A stream writer that cannot complete within the bound is
                // evidence that this Link is no longer a viable control
                // path.  Force the normal Link replacement/re-auth path so
                // callers do not keep retrying the same stuck connection.
                self.close("control stream send timeout");
                Err(CarrierError::ControlStreamTimeout)
            }
        }
    }
    pub async fn recv_control(&self) -> Result<crate::control::ControlMessage, CarrierError> {
        let mut stream = self
            .connection
            .accept_uni()
            .await
            .map_err(|e| CarrierError::Protocol(e.to_string()))?;
        // The control header is outside its u16 body length. RFC-0016 allows
        // a TopologySync body to fill that field exactly.
        let raw = read_bytes(&mut stream, usize::from(u16::MAX) + 3).await?;
        crate::control::ControlMessage::decode(&raw)
            .map_err(|e| CarrierError::Protocol(e.to_string()))
    }
    pub async fn wait_closed(&self) {
        self.connection.closed().await;
    }
    pub fn close_reason(&self) -> Option<quinn::ConnectionError> {
        self.connection.close_reason()
    }
    pub fn close(&self, reason: &str) {
        self.lifecycle_token.revoke();
        self.connection.close(0u32.into(), reason.as_bytes());
    }
}

impl crate::link::LinkHandle for Link {
    fn peer_name(&self) -> &str {
        &self.peer
    }

    fn peer_identity(&self) -> NodeId {
        self.peer_identity
    }

    fn instance(&self) -> u64 {
        self.instance()
    }

    fn is_healthy(&self) -> bool {
        self.is_healthy()
    }

    fn set_healthy(&self, healthy: bool) {
        self.set_healthy(healthy);
    }

    fn should_log_dataplane_warning(&self) -> bool {
        self.should_log_dataplane_warning()
    }

    fn is_closed(&self) -> bool {
        self.close_reason().is_some()
    }

    fn send_forward(&self, frame: &[u8]) -> Result<(), crate::link::LinkError> {
        Link::send_forward(self, frame).map_err(Into::into)
    }

    fn send_control<'a>(
        &'a self,
        message: &'a crate::control::ControlMessage,
    ) -> crate::link::LinkFuture<'a> {
        Box::pin(async move { Link::send_control(self, message).await.map_err(Into::into) })
    }
}

impl From<crate::link::LinkError> for CarrierError {
    fn from(error: crate::link::LinkError) -> Self {
        match error {
            crate::link::LinkError::AdmissionRejected => Self::AdmissionRejected,
            crate::link::LinkError::ControlStreamTimeout => Self::ControlStreamTimeout,
            crate::link::LinkError::WouldBlock => Self::WouldBlock,
            crate::link::LinkError::DatagramTooLarge { size, limit } => {
                Self::DatagramTooLarge { size, limit }
            }
            crate::link::LinkError::EndpointClosed => Self::EndpointClosed,
            crate::link::LinkError::Transport(message) => Self::Protocol(message),
        }
    }
}

impl From<CarrierError> for crate::link::LinkError {
    fn from(error: CarrierError) -> Self {
        match error {
            CarrierError::AdmissionRejected => Self::AdmissionRejected,
            CarrierError::ControlStreamTimeout => Self::ControlStreamTimeout,
            CarrierError::WouldBlock => Self::WouldBlock,
            CarrierError::DatagramTooLarge { size, limit } => {
                Self::DatagramTooLarge { size, limit }
            }
            CarrierError::EndpointClosed => Self::EndpointClosed,
            other => Self::Transport(other.to_string()),
        }
    }
}

pub(super) fn next_instance() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn is_local_oversize_message(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("message too long")
        || message.contains("emsgsize")
        || message.contains("os error 90")
}

pub(super) fn is_local_oversize_errno(errno: i32) -> bool {
    errno == libc::EMSGSIZE
}

pub(super) fn is_local_backpressure_errno(errno: i32) -> bool {
    errno == libc::EAGAIN || errno == libc::EWOULDBLOCK || errno == libc::ENOBUFS
}

#[cfg(target_os = "macos")]
pub(crate) fn bind_socket_interface(
    socket: &std::net::UdpSocket,
    interface: &str,
) -> Result<(), CarrierError> {
    use std::{ffi::CString, num::NonZeroU32, os::fd::AsRawFd};

    unsafe extern "C" {
        fn if_nametoindex(ifname: *const std::ffi::c_char) -> u32;
        fn setsockopt(
            socket: std::ffi::c_int,
            level: std::ffi::c_int,
            option_name: std::ffi::c_int,
            option_value: *const std::ffi::c_void,
            option_len: u32,
        ) -> std::ffi::c_int;
    }
    const IPPROTO_IP: std::ffi::c_int = 0;
    const IP_BOUND_IF: std::ffi::c_int = 25;
    let interface = CString::new(interface).map_err(|_| {
        CarrierError::Protocol("carrier_interface cannot contain a NUL byte".into())
    })?;
    let index =
        NonZeroU32::new(unsafe { if_nametoindex(interface.as_ptr()) }).ok_or_else(|| {
            CarrierError::Protocol(format!(
                "unknown carrier interface {}",
                interface.to_string_lossy()
            ))
        })?;
    let result = unsafe {
        setsockopt(
            socket.as_raw_fd(),
            IPPROTO_IP,
            IP_BOUND_IF,
            (&index.get() as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(CarrierError::Protocol(format!(
            "binding QUIC carrier to interface {} failed: {}",
            interface.to_string_lossy(),
            std::io::Error::last_os_error()
        )))
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn bind_socket_interface(
    _: &std::net::UdpSocket,
    interface: &str,
) -> Result<(), CarrierError> {
    Err(CarrierError::Protocol(format!(
        "carrier_interface ({interface}) is supported only on macOS"
    )))
}

#[cfg(target_os = "linux")]
pub(crate) fn set_socket_mark(socket: &std::net::UdpSocket, mark: u32) -> Result<(), CarrierError> {
    unsafe extern "C" {
        fn setsockopt(
            fd: std::os::fd::RawFd,
            level: std::ffi::c_int,
            option_name: std::ffi::c_int,
            option_value: *const std::ffi::c_void,
            option_len: u32,
        ) -> std::ffi::c_int;
    }
    // Linux's SOL_SOCKET/SO_MARK.  This requires CAP_NET_ADMIN, which `up`
    // already requires to create the TUN device.
    const SOL_SOCKET: std::ffi::c_int = 1;
    const SO_MARK: std::ffi::c_int = 36;
    use std::os::fd::AsRawFd;
    let result = unsafe {
        setsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(CarrierError::Protocol(format!(
            "setting Linux SO_MARK {mark:#x} failed: {}",
            std::io::Error::last_os_error()
        )))
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn set_socket_mark(_: &std::net::UdpSocket, _: u32) -> Result<(), CarrierError> {
    Err(CarrierError::Protocol(
        "fwmark is supported only on Linux".into(),
    ))
}

pub(super) async fn write_bytes(
    send: &mut quinn::SendStream,
    data: &[u8],
) -> Result<(), CarrierError> {
    send.write_all(data).await?;
    send.finish()
        .map_err(|e| CarrierError::Protocol(e.to_string()))?;
    Ok(())
}
pub(super) async fn read_bytes(
    recv: &mut quinn::RecvStream,
    limit: usize,
) -> Result<Vec<u8>, CarrierError> {
    Ok(recv.read_to_end(limit).await?)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        circuit::{CircuitId, OpenRequest},
        config::{CarrierProtocol, LinkHealthConfig},
        identity::{encode_public, generate},
    };
    use fec_link::FEC_READY_CAPACITY;

    pub(super) async fn join_task<T>(
        mut task: tokio::task::JoinHandle<T>,
        label: &str,
    ) -> Result<(), String> {
        match tokio::time::timeout(Duration::from_secs(2), &mut task).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => Err(format!("{label} panicked: {error}")),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err(format!("{label} timed out and was aborted"))
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fwmark_is_applied_to_the_carrier_socket() {
        // Local developer test runs are commonly unprivileged.  The remote
        // network suite runs this test as root and verifies the actual value.
        if crate::platform::effective_uid() != 0 {
            return;
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        set_socket_mark(&socket, 0x42).unwrap();
        let mut mark = 0_u32;
        let mut length = std::mem::size_of::<u32>() as u32;
        let result = unsafe {
            getsockopt(
                socket.as_raw_fd(),
                SOL_SOCKET,
                SO_MARK,
                (&mut mark as *mut u32).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(mark, 0x42);
    }

    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        fn getsockopt(
            fd: std::os::fd::RawFd,
            level: std::ffi::c_int,
            option_name: std::ffi::c_int,
            option_value: *mut std::ffi::c_void,
            option_len: *mut u32,
        ) -> std::ffi::c_int;
    }

    #[cfg(target_os = "linux")]
    use std::os::fd::AsRawFd;

    #[cfg(target_os = "linux")]
    const SOL_SOCKET: std::ffi::c_int = 1;
    #[cfg(target_os = "linux")]
    const SO_MARK: std::ffi::c_int = 36;

    #[tokio::test]
    async fn authenticated_quic_link_transports_datagrams() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = crate::test_support::loopback_endpoint(CarrierProtocol::Quic);
        let addr = server.local_addr().unwrap();
        let peers = BTreeMap::from([(
            "client".to_owned(),
            crate::config::Peer {
                accept_connections: Some(true),
                ..crate::test_support::peer(encode_public(&client_key.verifying_key()))
            },
        )]);
        let server_task = tokio::spawn(async move {
            server
                .accept(&peers, false, &server_key, 1_000)
                .await
                .unwrap()
        });
        let client = crate::test_support::loopback_endpoint(CarrierProtocol::Quic);
        let link = Arc::new(
            client
                .connect(addr, "server", &server_public, &client_key, 1_000)
                .await
                .unwrap(),
        );
        assert!(link.instance() > 0);
        assert!(link.lifecycle_token().is_active());
        link.set_healthy(true);
        assert!(link.is_healthy());
        assert!(link.fec_enabled());
        assert_eq!(link.fec_repair_rate_milli(), 1_000);
        assert!(link.take_capacity_monitor().is_none());
        let pmtu_worker = link.take_bare_pmtu_worker().unwrap();
        assert!(link.take_bare_pmtu_worker().is_none());
        let feedback_worker = link.take_fec_feedback_worker().unwrap();
        let recovery_worker = link.take_fec_recovery_worker().unwrap();
        let tail_worker = link.take_fec_tail_worker().unwrap();
        assert!(link.take_fec_feedback_worker().is_none());
        assert!(link.take_fec_recovery_worker().is_none());
        assert!(link.take_fec_tail_worker().is_none());
        assert!(link.take_fec_report().is_none());
        assert!(link.max_datagram_size().is_some());
        assert!(link.confirmed_user_ip_capacity().is_some());
        assert!(!link.topology_ready());
        assert!(!link.mark_topology_snapshot_acknowledged());
        assert!(link.mark_topology_snapshot_received());
        assert!(link.topology_ready());
        link.mark_topology_unsynchronized();
        assert!(!link.topology_ready());
        assert!(!link.mark_topology_snapshot_received());
        let advertisement = LinkStateAdvertisement {
            origin: NodeId::from_bytes([1; 16]),
            sequence: 1,
            expires_at: 1,
            neighbors: Vec::new(),
            public_key: crate::test_support::verifying_key("unsigned"),
            signature: ed25519_dalek::Signature::from_bytes(&[0; 64]),
        };
        assert!(link.queue_topology_deltas(vec![advertisement]).await);
        assert_eq!(link.take_topology_deltas().await.len(), 1);
        link.clear_topology_deltas().await;
        link.last_dataplane_warning_second
            .store(u64::MAX, Ordering::Relaxed);
        assert!(link.should_log_dataplane_warning());
        assert!(!link.should_log_dataplane_warning());
        let saturated_report = |report_id| crate::fec::FecReport {
            report_id,
            samples: 128,
            loss_ppm: 1_000_000,
            burst_milli: 1_000,
        };
        assert_eq!(
            link.apply_fec_report(saturated_report(1)),
            FecReportHealth::Unchanged
        );
        assert_eq!(
            link.apply_fec_report(saturated_report(2)),
            FecReportHealth::Unchanged
        );
        assert_eq!(
            link.apply_fec_report(saturated_report(3)),
            FecReportHealth::Degraded
        );
        assert!(!link.is_healthy());
        link.set_healthy(true);
        assert!(!link.is_healthy());
        let valid_report = |report_id| crate::fec::FecReport {
            report_id,
            samples: 128,
            loss_ppm: 100_000,
            burst_milli: 1_000,
        };
        assert_eq!(
            link.apply_fec_report(valid_report(4)),
            FecReportHealth::Unchanged
        );
        assert_eq!(
            link.apply_fec_report(valid_report(5)),
            FecReportHealth::Recovered
        );
        assert!(link.is_healthy());
        let payload = vec![0x5a; crate::crypto::FRAME_OVERHEAD + 3];
        link.send_physical(PhysicalPayload::Keepalive).unwrap();
        link.send_physical(PhysicalPayload::Forward(payload.clone()))
            .unwrap();
        let accepted = Arc::new(server_task.await.unwrap());
        let queued_fec = vec![0x4c; crate::crypto::FRAME_OVERHEAD + 2];
        accepted
            .fec_ready
            .lock()
            .await
            .push_back(queued_fec.clone());
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Forward(queued_fec)
        );
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Keepalive
        );
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Forward(payload)
        );

        // A malformed bare-carrier frame is ignored by the physical receiver;
        // the following valid keepalive proves forged input cannot terminate
        // the sole receiver task.
        if let LinkCarrier::BareUdp {
            socket,
            remote,
            destination_receive_id,
            ..
        } = &link.carrier
        {
            let mut malformed = vec![0xff];
            malformed.extend_from_slice(&destination_receive_id.to_be_bytes());
            malformed.extend_from_slice(&[0; 8]);
            socket.send(*remote, &malformed).unwrap();
            link.send_physical(PhysicalPayload::Keepalive).unwrap();
            assert_eq!(
                accepted.recv_physical().await.unwrap(),
                PhysicalPayload::Keepalive
            );
        }

        // Exercise the physical FEC receive path with a source followed by
        // its authenticated repair.  The source is delivered immediately;
        // the repair is then consumed by the decoder before the following
        // keepalive gives the receiver a non-FEC payload to return.
        let fec_frame = vec![0x6b; crate::crypto::FRAME_OVERHEAD + 3];
        let (source, repairs) = link.fec.push_source(&fec_frame).unwrap();
        let repair_count = repairs.len();
        let duplicate_repair = repairs.first().cloned();
        link.send_physical(PhysicalPayload::FecSource {
            transmission_sequence: source.transmission_sequence,
            esi: source.esi,
            frame: source.frame,
        })
        .unwrap();
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Forward(fec_frame)
        );
        for repair in repairs {
            link.send_physical(PhysicalPayload::FecRepair {
                transmission_sequence: repair.transmission_sequence,
                rid: repair.rid,
                first_esi: repair.first_esi,
                symbol_count: repair.symbol_count,
                vector: repair.vector,
            })
            .unwrap();
        }
        if let Some(repair) = duplicate_repair {
            let discarded_before = accepted.metrics().fec_discarded;
            link.send_physical(PhysicalPayload::FecRepair {
                transmission_sequence: repair.transmission_sequence,
                rid: repair.rid,
                first_esi: repair.first_esi,
                symbol_count: repair.symbol_count,
                vector: repair.vector,
            })
            .unwrap();
            link.send_physical(PhysicalPayload::Keepalive).unwrap();
            assert_eq!(
                accepted.recv_physical().await.unwrap(),
                PhysicalPayload::Keepalive
            );
            assert!(accepted.metrics().fec_discarded > discarded_before);
        }
        link.send_physical(PhysicalPayload::Keepalive).unwrap();
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Keepalive
        );
        assert!(accepted.metrics().fec_rx_repairs >= repair_count as u64);

        let client_feedback_task = tokio::spawn(feedback_worker);
        let server_feedback_task =
            tokio::spawn(accepted.clone().take_fec_feedback_worker().unwrap());
        for index in 0..128 {
            let payload = vec![index as u8; crate::crypto::FRAME_OVERHEAD + 3];
            link.send_forward(&payload).unwrap();
            loop {
                if matches!(
                    accepted.recv_physical().await.unwrap(),
                    PhysicalPayload::Forward(_)
                ) {
                    break;
                }
            }
        }
        let report = tokio::time::timeout(Duration::from_secs(2), link.recv_control())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            report,
            crate::control::ControlMessage::FecReport(_)
        ));

        let client_recovery_task = tokio::spawn(recovery_worker);
        let client_tail_task = tokio::spawn(tail_worker);
        tokio::time::sleep(Duration::from_millis(100)).await;
        link.send_control(&crate::control::ControlMessage::Ping)
            .await
            .unwrap();
        assert!(matches!(
            accepted.recv_control().await.unwrap(),
            crate::control::ControlMessage::Ping
        ));
        accepted
            .send_control(&crate::control::ControlMessage::Pong)
            .await
            .unwrap();
        assert!(matches!(
            link.recv_control().await.unwrap(),
            crate::control::ControlMessage::Pong
        ));

        // Run the bare PMTU worker against the authenticated Probe/ProbeAck
        // path.  Both physical receivers remain active so the worker can
        // complete a probe instead of merely being constructed.
        let server_physical_link = accepted.clone();
        let server_physical_task =
            tokio::spawn(
                async move { while server_physical_link.recv_physical().await.is_ok() {} },
            );
        let client_physical_link = link.clone();
        let client_physical_task =
            tokio::spawn(
                async move { while client_physical_link.recv_physical().await.is_ok() {} },
            );
        let pmtu_task = tokio::spawn(pmtu_worker);
        tokio::time::sleep(Duration::from_millis(100)).await;
        pmtu_task.abort();
        let _ = pmtu_task.await;
        link.close("FEC worker test complete");
        accepted.close("FEC worker test complete");
        join_task(server_physical_task, "server physical receiver")
            .await
            .unwrap();
        join_task(client_physical_task, "client physical receiver")
            .await
            .unwrap();
        link.record_forward_queue_drop(2);
        assert!(link.metrics().forward_queue_drops >= 2);
        let task_results = [
            join_task(client_feedback_task, "client FEC feedback worker").await,
            join_task(server_feedback_task, "server FEC feedback worker").await,
            join_task(client_recovery_task, "client FEC recovery worker").await,
            join_task(client_tail_task, "client FEC tail worker").await,
        ];
        for result in task_results {
            assert!(result.is_ok(), "{result:?}");
        }
    }

    #[tokio::test]
    async fn full_quic_link_transports_datagrams_and_control_streams() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = crate::test_support::loopback_endpoint(CarrierProtocol::QuicFull);
        let addr = server.local_addr().unwrap();
        let peers = BTreeMap::from([(
            "client".to_owned(),
            crate::config::Peer {
                accept_connections: Some(true),
                ..crate::test_support::peer(encode_public(&client_key.verifying_key()))
            },
        )]);
        let server_task =
            tokio::spawn(
                async move { server.accept(&peers, false, &server_key, 0).await.unwrap() },
            );
        let client = crate::test_support::loopback_endpoint(CarrierProtocol::QuicFull);
        let link = Arc::new(
            client
                .connect(addr, "server", &server_public, &client_key, 0)
                .await
                .unwrap(),
        );
        assert!(link.lifecycle_token().is_active());
        assert!(!link.fec_enabled());
        assert_eq!(link.fec_repair_rate_milli(), 0);
        assert!(link.take_capacity_monitor().is_some());
        assert!(link.take_capacity_monitor().is_none());
        assert!(link.take_bare_pmtu_worker().is_none());
        assert!(link.take_fec_feedback_worker().is_none());
        assert!(link.take_fec_recovery_worker().is_none());
        assert!(link.take_fec_tail_worker().is_none());
        assert!(link.take_fec_report().is_none());
        assert!(link.max_datagram_size().is_some());
        assert!(link.confirmed_user_ip_capacity().is_some());

        link.send_physical(PhysicalPayload::Keepalive).unwrap();
        let payload = vec![0x3c; crate::crypto::FRAME_OVERHEAD + 7];
        link.send_forward(&payload).unwrap();
        let accepted = server_task.await.unwrap();
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Keepalive
        );
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Forward(payload)
        );

        link.send_control(&crate::control::ControlMessage::Ping)
            .await
            .unwrap();
        assert!(matches!(
            accepted.recv_control().await.unwrap(),
            crate::control::ControlMessage::Ping
        ));
        accepted
            .send_control(&crate::control::ControlMessage::Pong)
            .await
            .unwrap();
        assert!(matches!(
            link.recv_control().await.unwrap(),
            crate::control::ControlMessage::Pong
        ));
    }

    #[tokio::test]
    async fn three_node_signed_circuit_forwards_opaque_payload() {
        let source_key = generate();
        let destination_key = generate();
        let source_id = NodeId::of(&source_key.verifying_key());
        let destination_id = NodeId::of(&destination_key.verifying_key());
        let relay_id = NodeId::from_bytes([0x11; 16]);
        let request = OpenRequest::new(
            source_id,
            &source_key,
            destination_id,
            vec![source_id, relay_id, destination_id],
            CircuitId([4; 16]),
            [5; 32],
        );
        assert!(request.verify().is_ok());
        let encoded = request.encode_body();
        let decoded = OpenRequest::decode_body(&encoded).unwrap();
        assert_eq!(decoded.encode_body(), encoded);
        let forwarded = decoded.forwarded().unwrap();
        assert_eq!(forwarded.path, request.path);
        assert!(forwarded.verify().is_ok());
    }

    pub(super) fn bare_pmtu(link: &Link) -> &BarePmtu {
        match &link.carrier {
            LinkCarrier::BareUdp { pmtu, .. } => pmtu,
            LinkCarrier::Quic { .. } => panic!("full QUIC Links have no bare PMTU state"),
        }
    }

    pub(super) fn accepting_peers(
        name: &str,
        key: &ed25519_dalek::SigningKey,
    ) -> BTreeMap<String, crate::config::Peer> {
        BTreeMap::from([(
            name.to_owned(),
            crate::config::Peer {
                accept_connections: Some(true),
                ..crate::test_support::peer(encode_public(&key.verifying_key()))
            },
        )])
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bind_socket_interface_rejects_invalid_interfaces() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(matches!(
            bind_socket_interface(&socket, "lo\0invalid"),
            Err(CarrierError::Protocol(message)) if message.contains("NUL")
        ));
        assert!(matches!(
            bind_socket_interface(&socket, "tinect-no-such-interface0"),
            Err(CarrierError::Protocol(message)) if message.contains("unknown carrier interface")
        ));
        bind_socket_interface(&socket, "lo0").unwrap();
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn bind_socket_interface_is_rejected_off_macos() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(matches!(
            bind_socket_interface(&socket, "lo"),
            Err(CarrierError::Protocol(message)) if message.contains("supported only on macOS")
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn set_socket_mark_result_matches_caller_privileges() {
        // Unprivileged callers must see the SO_MARK failure instead of a
        // silently unmarked carrier socket; root (CI) exercises the Ok path.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let result = set_socket_mark(&socket, 0x17);
        if crate::platform::effective_uid() == 0 {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(CarrierError::Protocol(_))));
        }
    }

    #[tokio::test]
    async fn link_helper_methods_cover_error_and_accounting_paths() {
        use crate::link::LinkHandle;

        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = crate::test_support::loopback_endpoint(CarrierProtocol::Quic);
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task = tokio::spawn(async move {
            server
                .accept(&peers, false, &server_key, 1_000)
                .await
                .unwrap()
        });
        let client = crate::test_support::loopback_endpoint(CarrierProtocol::Quic);
        let link = Arc::new(
            client
                .connect(addr, "server", &server_public, &client_key, 1_000)
                .await
                .unwrap(),
        );
        let accepted = Arc::new(server_task.await.unwrap());
        // Authenticate probe acknowledgements on the accept side so the
        // ProbeAck path runs while the client drives its own assertions.
        let server_receiver = {
            let accepted = accepted.clone();
            tokio::spawn(async move { while accepted.recv_physical().await.is_ok() {} })
        };

        // FEC report queueing is only live on FEC-enabled links.
        let report = crate::fec::FecReport {
            report_id: 1,
            samples: 128,
            loss_ppm: 0,
            burst_milli: 0,
        };
        link.requeue_fec_report(report);
        assert!(link.take_fec_report().is_some());
        assert!(link.take_fec_report().is_none());

        let _subscription = link.subscribe_capacity_changed();

        for reason in [
            pmtu::PmtuFailureReason::LocalOversize,
            pmtu::PmtuFailureReason::QueuePressure,
            pmtu::PmtuFailureReason::AckTimeout,
            pmtu::PmtuFailureReason::PeerTeardown,
            pmtu::PmtuFailureReason::Protocol,
        ] {
            link.counters.record_pmtu_failure(reason);
        }
        let metrics = link.metrics();
        assert_eq!(metrics.pmtu_local_oversize, 1);
        assert_eq!(metrics.pmtu_queue_pressure, 1);
        assert_eq!(metrics.pmtu_ack_timeouts, 1);
        assert_eq!(metrics.pmtu_peer_teardowns, 1);
        assert_eq!(metrics.pmtu_protocol_errors, 1);

        assert!(link.tx_idle_for() < Duration::from_secs(60));
        assert!(link.rx_idle_for() < Duration::from_secs(60));

        // The single Forward consumer is explicit; a published frame reaches
        // it, and publishing after it is gone records a queue drop.
        let mut receiver = link
            .take_forward_receiver()
            .await
            .expect("the first consumer claims the forward queue");
        assert!(link.take_forward_receiver().await.is_none());
        link.publish_forward(vec![1, 2, 3]);
        assert_eq!(receiver.recv().await, Some(vec![1, 2, 3]));
        drop(receiver);
        link.publish_forward(vec![4]);
        assert!(link.metrics().forward_queue_drops >= 1);

        // The recovered-frames queue is bounded and reports its drops.
        link.enqueue_fec_frames((0..FEC_READY_CAPACITY + 10).map(|value| vec![value as u8; 4]))
            .await;
        assert!(link.metrics().forward_queue_drops >= 11);

        // Direct datagram sends enforce the wire budget before hitting QUIC.
        let limit = link.max_datagram_size().unwrap();
        assert!(matches!(
            link.send_datagram(vec![0; limit + 1]),
            Err(CarrierError::DatagramTooLarge { .. })
        ));
        assert!(link.metrics().datagram_wire_oversize >= 1);

        // A well-formed bare PMTU probe is D0 traffic and is answered.
        link.send_physical(PhysicalPayload::Probe {
            probe_id: 1,
            target_len: 100,
            padding: vec![0; 100 - 39],
        })
        .unwrap();
        // Probe targets outside the link bounds or inconsistent with the
        // sealed length are rejected before any carrier write.
        for (target_len, padding) in [(30_u16, vec![]), (u16::MAX, vec![]), (100, vec![])] {
            assert!(matches!(
                link.send_physical(PhysicalPayload::Probe {
                    probe_id: 2,
                    target_len,
                    padding,
                }),
                Err(CarrierError::Protocol(_))
            ));
        }
        // Oversize and truncated payloads are rejected before sealing.
        assert!(matches!(
            link.send_physical(PhysicalPayload::FecSource {
                transmission_sequence: 0,
                esi: 0,
                frame: vec![0; 4_096],
            }),
            Err(CarrierError::DatagramTooLarge { .. })
        ));
        // On a FEC-enabled link, send_forward enters the FEC source batch and
        // a truncated frame is rejected by the encoder.
        assert!(matches!(
            link.send_forward(&[1, 2, 3]),
            Err(CarrierError::Protocol(message)) if message.contains("FEC source")
        ));
        assert!(matches!(
            link.send_forward(&vec![0; 4_096]),
            Err(CarrierError::DatagramTooLarge { .. })
        ));

        // Recovery-class control messages use their own writer semaphore and
        // the S1 admission class.
        link.send_control(&crate::control::ControlMessage::TopologySyncRequest { reason: 1 })
            .await
            .unwrap();
        link.send_control(&crate::control::ControlMessage::TopologySync {
            mode: crate::control::TopologySyncMode::Snapshot,
            sync_id: 1,
            chunk_index: 0,
            chunk_count: 1,
            advertisements: vec![],
        })
        .await
        .unwrap();
        assert!(matches!(
            accepted.recv_control().await.unwrap(),
            crate::control::ControlMessage::TopologySyncRequest { reason: 1 }
        ));
        assert!(matches!(
            accepted.recv_control().await.unwrap(),
            crate::control::ControlMessage::TopologySync { sync_id: 1, .. }
        ));

        // The LinkHandle trait surface forwards to the same implementation.
        assert_eq!(LinkHandle::peer_name(link.as_ref()), "server");
        assert_eq!(LinkHandle::peer_identity(link.as_ref()), link.peer_identity);
        assert_eq!(LinkHandle::instance(link.as_ref()), link.instance());
        assert!(!LinkHandle::is_healthy(link.as_ref()));
        LinkHandle::send_forward(link.as_ref(), &[7; crate::crypto::FRAME_OVERHEAD + 1]).unwrap();
        LinkHandle::send_control(link.as_ref(), &crate::control::ControlMessage::Ping)
            .await
            .unwrap();
        assert!(matches!(
            accepted.recv_control().await.unwrap(),
            crate::control::ControlMessage::Ping
        ));

        // A queued report plus a dead connection exercises the feedback
        // worker's retry-and-abandon path.
        link.requeue_fec_report(crate::fec::FecReport {
            report_id: 2,
            samples: 128,
            loss_ppm: 0,
            burst_milli: 0,
        });
        let feedback_worker = link.take_fec_feedback_worker().unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
        let feedback_task = tokio::spawn(feedback_worker);
        join_task(feedback_task, "FEC feedback worker")
            .await
            .expect("feedback worker should stop after link close");
        assert!(link.metrics().fec_feedback_retries >= 1);

        assert!(link.close_reason().is_some());
        tokio::time::timeout(Duration::from_secs(2), link.wait_closed())
            .await
            .unwrap();
        // Sends after close surface the carrier error and are accounted.
        assert!(matches!(
            link.send_datagram(vec![1]),
            Err(CarrierError::Quinn(_))
        ));
        assert!(link.metrics().datagram_send_errors >= 1);

        server_receiver.abort();
        let server_receiver_result = server_receiver.await;
        assert!(
            server_receiver_result.is_ok()
                || server_receiver_result
                    .as_ref()
                    .is_err_and(tokio::task::JoinError::is_cancelled)
        );
    }

    #[tokio::test]
    async fn full_quic_link_rejects_fec_payloads_and_reports() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = crate::test_support::loopback_endpoint(CarrierProtocol::QuicFull);
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(
                async move { server.accept(&peers, false, &server_key, 0).await.unwrap() },
            );
        let client = crate::test_support::loopback_endpoint(CarrierProtocol::QuicFull);
        let link = client
            .connect(addr, "server", &server_public, &client_key, 0)
            .await
            .unwrap();
        let accepted = server_task.await.unwrap();
        assert!(!link.fec_enabled());

        assert!(matches!(
            link.send_physical(PhysicalPayload::FecSource {
                transmission_sequence: 0,
                esi: 0,
                frame: vec![1; crate::crypto::FRAME_OVERHEAD + 3],
            }),
            Err(CarrierError::Protocol(message)) if message.contains("without negotiated FEC")
        ));
        assert!(matches!(
            link.send_physical(PhysicalPayload::FecRepair {
                transmission_sequence: 0,
                rid: 0,
                first_esi: 0,
                symbol_count: 1,
                vector: vec![1],
            }),
            Err(CarrierError::Protocol(message)) if message.contains("without negotiated FEC")
        ));

        assert!(matches!(
            link.send_forward(&[1, 2, 3]),
            Err(CarrierError::Protocol(message)) if message.contains("physical payload is truncated")
        ));
        let limit = link.max_datagram_size().unwrap();
        assert!(matches!(
            link.send_forward(&vec![0; limit]),
            Err(CarrierError::DatagramTooLarge { .. })
        ));

        // Build valid authenticated FEC forms directly, then deliver them to
        // a link that negotiated no FEC. The receiver must account and drop
        // both forms while remaining available for ordinary traffic.
        for payload in [
            PhysicalPayload::FecSource {
                transmission_sequence: 1,
                esi: 0,
                frame: vec![0; crate::crypto::FRAME_OVERHEAD + 3],
            },
            PhysicalPayload::FecRepair {
                transmission_sequence: 1,
                rid: 0,
                first_esi: 0,
                symbol_count: 1,
                vector: vec![0; 1],
            },
        ] {
            let frame = link.physical.seal(&payload).unwrap();
            link.send_datagram(frame).unwrap();
        }
        link.send_physical(PhysicalPayload::Keepalive).unwrap();
        assert_eq!(
            accepted.recv_physical().await.unwrap(),
            PhysicalPayload::Keepalive
        );
        assert_eq!(accepted.metrics().fec_invalid, 2);
        let report = crate::fec::FecReport {
            report_id: 1,
            samples: 128,
            loss_ppm: 1_000_000,
            burst_milli: 1_000,
        };
        assert_eq!(link.apply_fec_report(report), FecReportHealth::Unchanged);
        assert!(link.take_fec_report().is_none());
        link.requeue_fec_report(report);
        assert!(link.take_fec_report().is_none());
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn bare_udp_ipv6_links_use_ipv6_capacity_bounds() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let ipv6_endpoint = || {
            LinkEndpoint::bind(
                CarrierProtocol::Quic,
                "[::1]:0".parse().unwrap(),
                &LinkHealthConfig::default(),
                &UnderlayOptions::default(),
            )
            .unwrap()
        };
        let server = ipv6_endpoint();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(
                async move { server.accept(&peers, false, &server_key, 0).await.unwrap() },
            );
        let client = ipv6_endpoint();
        let link = client
            .connect(addr, "server", &server_public, &client_key, 0)
            .await
            .unwrap();
        assert_eq!(bare_pmtu(&link).target_upper, 1_452);
        assert_eq!(bare_pmtu(&link).state.lock().upper_bound, 1_448);
        let accepted = server_task.await.unwrap();
        assert_eq!(bare_pmtu(&accepted).target_upper, 1_452);
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    /// Authenticated bare-UDP link pair used by the PMTU and tail-worker
    /// tests. Returns the client link, the accepted server link, the client
    /// bare socket (for raw crafted frames), and the server address.
    pub(super) async fn bare_quic_link_pair(
        repair_rate: u16,
    ) -> (Arc<Link>, Arc<Link>, Arc<BareEndpoint>, SocketAddr) {
        let pair = crate::test_support::LinkPairSpec {
            repair_rate,
            ..Default::default()
        }
        .connect()
        .await;
        (
            pair.client_link,
            pair.server_link,
            pair.client_endpoint.bare().clone(),
            pair.server_endpoint.local_addr().unwrap(),
        )
    }

    /// Authenticated full-QUIC link pair (no bare carrier) used by the FEC
    /// worker and capacity-monitor tests.
    pub(super) async fn full_quic_link_pair(repair_rate: u16) -> (Arc<Link>, Arc<Link>) {
        let pair = crate::test_support::LinkPairSpec {
            protocol: CarrierProtocol::QuicFull,
            repair_rate,
            ..Default::default()
        }
        .connect()
        .await;
        (pair.client_link, pair.server_link)
    }

    fn saturated_fec_report(report_id: u64) -> crate::fec::FecReport {
        crate::fec::FecReport {
            report_id,
            samples: 128,
            loss_ppm: 1_000_000,
            burst_milli: 1_000,
        }
    }

    /// The shared bare socket is nonblocking: a fresh socket can transiently
    /// report WouldBlock before it is writable. Retry briefly, as the other
    /// bare-socket tests do.
    async fn bare_send_when_writable(socket: &BareEndpoint, remote: SocketAddr, frame: &[u8]) {
        for _ in 0..100 {
            match socket.send(remote, frame) {
                Ok(_) => return,
                Err(CarrierError::Protocol(message)) if message.contains("would block") => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("unexpected bare send error: {error}"),
            }
        }
        panic!("bare socket stayed congested");
    }

    #[tokio::test]
    async fn fec_workers_exit_when_the_link_is_dropped() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        let feedback = link.take_fec_feedback_worker().unwrap();
        let recovery = link.take_fec_recovery_worker().unwrap();
        let tail = link.take_fec_tail_worker().unwrap();
        // Once the last strong Link reference is gone, every worker's weak
        // upgrade fails and the worker must return instead of leaking.
        drop(accepted);
        drop(link);
        for (worker, label) in [
            (feedback, "feedback"),
            (recovery, "recovery"),
            (tail, "tail"),
        ] {
            tokio::time::timeout(Duration::from_secs(2), worker)
                .await
                .unwrap_or_else(|_| panic!("{label} worker should exit after the Link is dropped"));
        }
    }

    #[tokio::test]
    async fn fec_feedback_worker_retries_when_control_sends_stall() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        // Hold every S0 writer slot so the report send parks inside the
        // worker's bounded timeout while the connection itself stays up.
        let permits = link
            .s0_stream_writers
            .acquire_many(8)
            .await
            .expect("S0 writer permits");
        link.requeue_fec_report(crate::fec::FecReport {
            report_id: 1,
            samples: 128,
            loss_ppm: 0,
            burst_milli: 0,
        });
        let worker = tokio::spawn(link.take_fec_feedback_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(2_300)).await;
        // The timed-out send is requeued and retried with backoff; the worker
        // keeps running because the connection is still alive.
        assert!(link.metrics().fec_feedback_retries >= 1);
        assert!(!worker.is_finished());
        drop(permits);
        link.close("test shutdown");
        accepted.close("test shutdown");
        join_task(worker, "FEC feedback worker").await.unwrap();
    }

    #[tokio::test]
    async fn fec_recovery_worker_stops_when_the_carrier_is_torn_down() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        for report_id in 1..=3 {
            link.apply_fec_report(saturated_fec_report(report_id));
        }
        assert!(link.fec.is_data_degraded());
        let worker = link.take_fec_recovery_worker().unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
        // A Quinn teardown error from the recovery probe batch is terminal:
        // the worker must return instead of retrying a dead connection.
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("recovery worker should stop after carrier teardown");
    }

    #[tokio::test]
    async fn fec_recovery_worker_tolerates_local_send_rejections_until_close() {
        let (link, accepted, ..) = bare_quic_link_pair(1_000).await;
        for report_id in 1..=3 {
            link.apply_fec_report(saturated_fec_report(report_id));
        }
        assert!(link.fec.is_data_degraded());
        // Shrink the confirmed budget so every recovery probe batch is
        // rejected locally with DatagramTooLarge before it reaches the socket.
        bare_pmtu(&link).capacity.store(1, Ordering::Relaxed);
        let rejected_before = link.metrics().datagram_wire_oversize;
        let worker = tokio::spawn(link.take_fec_recovery_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(link.metrics().datagram_wire_oversize > rejected_before);
        // Local rejections are not terminal: the worker is parked in its
        // probe interval until the Link is closed.
        assert!(!worker.is_finished());
        link.close("test shutdown");
        accepted.close("test shutdown");
        join_task(worker, "FEC recovery worker").await.unwrap();
    }

    #[tokio::test]
    async fn fec_tail_worker_backs_off_while_tail_repairs_stay_pending() {
        let (link, accepted, ..) = bare_quic_link_pair(1_000).await;
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        link.fec
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        link.fec.force_tail_idle_for_test();
        // Every tail flush attempt is rejected locally as oversize, so the
        // repairs stay pending and the worker retries with bounded backoff.
        bare_pmtu(&link).capacity.store(1, Ordering::Relaxed);
        let rejected_before = link.metrics().datagram_wire_oversize;
        let worker = tokio::spawn(link.take_fec_tail_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(link.metrics().datagram_wire_oversize > rejected_before);
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        assert!(!worker.is_finished());
        link.close("test shutdown");
        accepted.close("test shutdown");
        join_task(worker, "FEC tail worker").await.unwrap();
    }

    #[tokio::test]
    async fn fec_tail_worker_stops_after_a_fatal_send_error() {
        let (link, accepted) = full_quic_link_pair(1_000).await;
        let frame = vec![1; crate::crypto::FRAME_OVERHEAD + 3];
        link.fec
            .send_source_batch(
                &frame,
                |_source| Ok(()),
                |_repair| Err(CarrierError::WouldBlock),
            )
            .unwrap();
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        link.fec.force_tail_idle_for_test();
        // Exhaust the physical session sequence space: sealing the tail
        // repair then fails with a fatal (non-local) protocol error even
        // though the connection itself stays healthy.
        link.physical.exhaust_send_sequence_for_test();
        let worker = link.take_fec_tail_worker().unwrap();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .expect("tail worker should stop after a fatal send error");
        // The unsent repairs stay queued; only the worker stops.
        assert!(link.fec.tail_pending.load(Ordering::Acquire));
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn bare_send_forward_maps_local_oversize_errno_to_a_budget_error() {
        let (link, accepted, ..) = bare_quic_link_pair(0).await;
        // Inflate the confirmed budget so the frame passes the local size
        // checks and the kernel is the one to reject the oversize datagram.
        bare_pmtu(&link).capacity.store(100_000, Ordering::Relaxed);
        let rejected_before = link.metrics().datagram_wire_oversize;
        let frame = vec![0x55; 70_000];
        assert!(matches!(
            link.send_forward(&frame),
            Err(CarrierError::DatagramTooLarge { size, .. }) if size > 65_507
        ));
        assert_eq!(link.metrics().datagram_wire_oversize, rejected_before + 1);
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn bare_fec_source_send_maps_local_oversize_errno_to_a_budget_error() {
        let (link, accepted, ..) = bare_quic_link_pair(1_000).await;
        bare_pmtu(&link).capacity.store(100_000, Ordering::Relaxed);
        let rejected_before = link.metrics().datagram_wire_oversize;
        assert!(matches!(
            link.send_physical(PhysicalPayload::FecSource {
                transmission_sequence: 0,
                esi: 0,
                frame: vec![0x55; 70_000],
            }),
            Err(CarrierError::DatagramTooLarge { size, .. }) if size > 65_507
        ));
        assert_eq!(link.metrics().datagram_wire_oversize, rejected_before + 1);
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn bare_recv_physical_skips_wrong_source_forged_and_malformed_frames() {
        let (link, accepted, client_bare, addr) = bare_quic_link_pair(0).await;
        let third = crate::test_support::loopback_endpoint(CarrierProtocol::Quic);
        let third_bare = third.bare();
        let receive_id = accepted.receive_id.get();

        // A datagram routed to this link's receive id but sent by a stranger
        // is skipped before authentication and never counted.
        let mut junk = vec![crate::physical::FORM_FORWARD];
        junk.extend_from_slice(&receive_id.to_be_bytes());
        junk.extend_from_slice(&[7; 8 + 16]);
        bare_send_when_writable(third_bare, addr, &junk).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        // An authenticated probe whose wire length contradicts its target is
        // dropped without an acknowledgement.
        let forged = link
            .physical
            .seal(&PhysicalPayload::Probe {
                probe_id: 9,
                target_len: 100,
                padding: vec![0; 10],
            })
            .unwrap();
        let mut wire = Vec::with_capacity(forged.len() + 4);
        wire.push(forged[0]);
        wire.extend_from_slice(&receive_id.to_be_bytes());
        wire.extend_from_slice(&forged[1..]);
        bare_send_when_writable(&client_bare, addr, &wire).await;

        // A frame that fails authentication is dropped (and its rejection
        // logged) without stopping the sole physical receiver.
        let mut malformed = vec![crate::physical::FORM_FORWARD];
        malformed.extend_from_slice(&receive_id.to_be_bytes());
        malformed.extend_from_slice(&[9; 8 + 16]);
        bare_send_when_writable(&client_bare, addr, &malformed).await;

        link.send_physical(PhysicalPayload::Keepalive).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), accepted.recv_physical())
                .await
                .expect("receiver should survive forged input")
                .unwrap(),
            PhysicalPayload::Keepalive
        );
        // Only source-matched frames (probe, malformed, keepalive) count.
        assert_eq!(accepted.metrics().rx_datagrams, 3);
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn full_quic_link_drops_probe_payloads_without_a_bare_carrier() {
        let (link, accepted) = full_quic_link_pair(0).await;
        link.send_physical(PhysicalPayload::Probe {
            probe_id: 1,
            target_len: 39,
            padding: vec![],
        })
        .unwrap();
        link.send_physical(PhysicalPayload::ProbeAck {
            probe_id: 1,
            target_len: 39,
        })
        .unwrap();
        link.send_physical(PhysicalPayload::Keepalive).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), accepted.recv_physical())
                .await
                .expect("probes are consumed, not delivered")
                .unwrap(),
            PhysicalPayload::Keepalive
        );
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn queued_fec_frames_are_delivered_before_carrier_reads() {
        let (link, accepted) = full_quic_link_pair(0).await;
        link.enqueue_fec_frames(vec![vec![1, 2, 3], vec![4, 5, 6]])
            .await;
        for expected in [vec![1, 2, 3], vec![4, 5, 6]] {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), link.recv_physical())
                    .await
                    .unwrap()
                    .unwrap(),
                PhysicalPayload::Forward(expected)
            );
        }
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn recovered_fec_frames_are_delivered_after_a_repair() {
        let (link, accepted, ..) = bare_quic_link_pair(1_000).await;
        let frames: Vec<Vec<u8>> = (0..3_u8)
            .map(|index| vec![0x10 + index; crate::crypto::FRAME_OVERHEAD + 3])
            .collect();
        let mut generated = Vec::new();
        for frame in &frames {
            generated.push(link.fec.push_source(frame).unwrap());
        }
        // Deliver sources 0 and 2, skipping 1; the decoder delivers both
        // immediately. The repair then recovers frame 1 out of the gap.
        for index in [0_usize, 2] {
            let (source, _) = &generated[index];
            link.send_physical(PhysicalPayload::FecSource {
                transmission_sequence: source.transmission_sequence,
                esi: source.esi,
                frame: source.frame.clone(),
            })
            .unwrap();
        }
        // A duplicated source yields no delivery; the receiver drops it and
        // keeps reading instead of returning an empty batch.
        let (duplicate, _) = &generated[0];
        link.send_physical(PhysicalPayload::FecSource {
            transmission_sequence: duplicate.transmission_sequence,
            esi: duplicate.esi,
            frame: duplicate.frame.clone(),
        })
        .unwrap();
        let repair = &generated[2].1[0];
        link.send_physical(PhysicalPayload::FecRepair {
            transmission_sequence: repair.transmission_sequence,
            rid: repair.rid,
            first_esi: repair.first_esi,
            symbol_count: repair.symbol_count,
            vector: repair.vector.clone(),
        })
        .unwrap();
        for expected in [&frames[0], &frames[2], &frames[1]] {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), accepted.recv_physical())
                    .await
                    .unwrap()
                    .unwrap(),
                PhysicalPayload::Forward(expected.clone())
            );
        }
        let metrics = accepted.metrics();
        assert_eq!(metrics.fec_rx_sources, 2);
        assert_eq!(metrics.fec_rx_repairs, 1);
        assert_eq!(metrics.fec_recovered, 1);
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn recv_physical_accounts_for_rate_limited_and_discarded_repairs() {
        // A negotiated rate of 1 milli credits less than one repair, so the
        // very first repairs are already over the admission budget.
        let (link, accepted, ..) = bare_quic_link_pair(1).await;
        let vector = vec![9; 32];
        for rid in 7..=8 {
            link.send_physical(PhysicalPayload::FecRepair {
                transmission_sequence: rid,
                rid,
                first_esi: 0,
                symbol_count: 1,
                vector: vector.clone(),
            })
            .unwrap();
        }
        // Move the decoder window far forward so a repair for the old window
        // is discarded before any credit is charged.
        link.send_physical(PhysicalPayload::FecSource {
            transmission_sequence: 100,
            esi: 10_000,
            frame: vec![3; crate::crypto::FRAME_OVERHEAD + 3],
        })
        .unwrap();
        link.send_physical(PhysicalPayload::FecRepair {
            transmission_sequence: 101,
            rid: 9,
            first_esi: 0,
            symbol_count: 1,
            vector,
        })
        .unwrap();
        link.send_physical(PhysicalPayload::Keepalive).unwrap();
        // Drain recovered/forwarded frames until the keepalive proves every
        // repair above was processed in order.
        loop {
            if matches!(
                tokio::time::timeout(Duration::from_secs(2), accepted.recv_physical())
                    .await
                    .expect("repairs should not stop the receiver")
                    .unwrap(),
                PhysicalPayload::Keepalive
            ) {
                break;
            }
        }
        let metrics = accepted.metrics();
        assert_eq!(metrics.fec_rate_limited, 2);
        assert!(metrics.fec_discarded >= 1);
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn control_send_times_out_when_uni_stream_budget_is_exhausted() {
        let (link, accepted) = full_quic_link_pair(0).await;
        // Exhaust the negotiated uni-stream budget so the control writer
        // cannot open its stream; the peer never accepts them.
        let mut held = Vec::new();
        for _ in 0..41 {
            held.push(link.connection.open_uni().await.unwrap());
        }
        tokio::time::pause();
        let send = tokio::spawn({
            let link = link.clone();
            async move {
                link.send_control(&crate::control::ControlMessage::Ping)
                    .await
            }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(CONTROL_STREAM_SEND_TIMEOUT + Duration::from_secs(1)).await;
        let result = send.await.unwrap();
        assert!(matches!(result, Err(CarrierError::ControlStreamTimeout)));
        // A stuck control path closes the Link to force replacement.
        assert!(!link.lifecycle_token().is_active());
        tokio::time::resume();
        drop(held);
        accepted.close("test shutdown");
    }

    #[test]
    fn quic_too_large_is_a_local_datagram_rejection() {
        let error =
            classify_quic_datagram_error(quinn::SendDatagramError::TooLarge, 1_201, Some(1_200));
        assert!(error.is_local_datagram_rejection());
        assert!(matches!(
            error,
            CarrierError::DatagramTooLarge {
                size: 1_201,
                limit: 1_200
            }
        ));
    }

    #[test]
    fn quic_datagram_disable_is_not_a_local_rejection() {
        let error =
            classify_quic_datagram_error(quinn::SendDatagramError::Disabled, 1_201, Some(1_200));
        assert!(!error.is_local_datagram_rejection());
        assert!(matches!(error, CarrierError::Protocol(_)));
    }

    #[test]
    fn quic_connection_loss_remains_fatal() {
        let error = classify_quic_datagram_error(
            quinn::SendDatagramError::ConnectionLost(quinn::ConnectionError::TimedOut),
            1_201,
            Some(1_200),
        );
        assert!(!error.is_local_datagram_rejection());
        assert!(matches!(error, CarrierError::Quinn(_)));
    }

    #[test]
    fn quic_datagram_unsupported_by_peer_is_a_protocol_error() {
        let error = classify_quic_datagram_error(
            quinn::SendDatagramError::UnsupportedByPeer,
            1_201,
            Some(1_200),
        );
        assert!(!error.is_local_datagram_rejection());
        assert!(matches!(error, CarrierError::Protocol(_)));
    }

    #[test]
    fn bare_udp_send_errno_classification_keeps_pmtu_errors_distinct() {
        assert!(is_local_oversize_errno(libc::EMSGSIZE));
        assert!(is_local_backpressure_errno(libc::EAGAIN));
        assert!(is_local_backpressure_errno(libc::ENOBUFS));
        assert!(!is_local_oversize_errno(libc::EIO));
    }

    #[test]
    fn carrier_and_link_errors_preserve_local_admission_boundaries() {
        for error in [
            crate::link::LinkError::AdmissionRejected,
            crate::link::LinkError::ControlStreamTimeout,
            crate::link::LinkError::WouldBlock,
            crate::link::LinkError::EndpointClosed,
        ] {
            let carrier: CarrierError = error.clone().into();
            let round_trip: crate::link::LinkError = carrier.into();
            assert_eq!(round_trip, error);
        }
        let error = crate::link::LinkError::DatagramTooLarge {
            size: 1400,
            limit: 1200,
        };
        let carrier: CarrierError = error.clone().into();
        assert!(matches!(
            carrier,
            CarrierError::DatagramTooLarge {
                size: 1400,
                limit: 1200
            }
        ));
        let error = crate::link::LinkError::Transport("transport failed".into());
        assert!(matches!(
            CarrierError::from(error),
            CarrierError::Protocol(message) if message == "transport failed"
        ));

        assert!(is_local_oversize_message("MESSAGE TOO LONG"));
        assert!(is_local_oversize_message("send failed: EMSGSIZE"));
        assert!(is_local_oversize_message("os error 90"));
        assert!(!is_local_oversize_message("connection reset"));
        assert!(matches!(
            classify_quic_datagram_error(quinn::SendDatagramError::TooLarge, 1400, None,),
            CarrierError::DatagramTooLarge {
                size: 1400,
                limit: 1399
            }
        ));
    }

    #[tokio::test]
    async fn bare_udp_physical_uses_the_same_socket_as_quic_handshake() {
        let server_key = crate::identity::generate();
        let client_key = crate::identity::generate();
        let server_public = server_key.verifying_key();
        let server = crate::test_support::loopback_endpoint(CarrierProtocol::Quic);
        let address = server.local_addr().unwrap();
        let peers = BTreeMap::from([(
            "client".to_owned(),
            crate::config::Peer {
                accept_connections: Some(true),
                ..crate::test_support::peer(crate::identity::encode_public(
                    &client_key.verifying_key(),
                ))
            },
        )]);
        let server_task =
            tokio::spawn(
                async move { server.accept(&peers, false, &server_key, 0).await.unwrap() },
            );
        let client = crate::test_support::loopback_endpoint(CarrierProtocol::Quic);
        let client_link = client
            .connect(address, "server", &server_public, &client_key, 0)
            .await
            .unwrap();
        client_link
            .send_physical(PhysicalPayload::Probe {
                probe_id: 7,
                target_len: 1201,
                padding: vec![0; 1201 - 39],
            })
            .unwrap();
        let server_link = Arc::new(server_task.await.unwrap());
        let receiver_link = server_link.clone();
        let receiver = tokio::spawn(async move { receiver_link.recv_physical().await.unwrap() });
        // A PMTU probe is itself authenticated carrier activity.  It must
        // keep the link alive even though recv_physical consumes it rather
        // than returning it to the caller.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(server_link.rx_idle_for() < Duration::from_secs(1));
        let mut frame = vec![1; 24];
        frame.extend_from_slice(&[2; 8]);
        frame.extend_from_slice(&[3; 16]);
        client_link
            .send_physical(PhysicalPayload::Forward(frame.clone()))
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), receiver)
                .await
                .expect("bare packet should be routed")
                .unwrap(),
            PhysicalPayload::Forward(frame)
        );

        let forwarded = vec![4; crate::crypto::FRAME_OVERHEAD + 3];
        client_link.send_forward(&forwarded).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), server_link.recv_physical())
                .await
                .expect("bare send_forward packet should be routed")
                .unwrap(),
            PhysicalPayload::Forward(forwarded)
        );

        let receiver_link = server_link.clone();
        let closed_receiver = tokio::spawn(async move { receiver_link.recv_physical().await });
        // A bare-UDP receiver must follow the QUIC control connection's
        // lifetime.  Otherwise a reconnect leaves the old PMTU/physical
        // workers holding the Link alive and sending frames encrypted with
        // the superseded session key.
        client_link.close("test shutdown");
        let result = tokio::time::timeout(Duration::from_secs(2), closed_receiver)
            .await
            .expect("closed QUIC link should stop bare receiver")
            .expect("receiver task should join");
        assert!(matches!(result, Err(CarrierError::EndpointClosed)));
    }

    #[test]
    fn carrier_error_conversion_maps_oversize_and_transport_fallback() {
        let link: crate::link::LinkError = CarrierError::DatagramTooLarge {
            size: 1_400,
            limit: 1_200,
        }
        .into();
        assert_eq!(
            link,
            crate::link::LinkError::DatagramTooLarge {
                size: 1_400,
                limit: 1_200
            }
        );
        let link: crate::link::LinkError = CarrierError::Protocol("boom".into()).into();
        assert_eq!(
            link,
            crate::link::LinkError::Transport("protocol error: boom".into())
        );
    }
}
