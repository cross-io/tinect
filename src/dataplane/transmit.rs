//! The TUN transmit path. Every packet the local stack writes to the TUN
//! device leaves through exactly one stage: the exit-side return path, a
//! restored direct-fallback FakeIP reply, direct egress, or a secure circuit
//! drained by a per-exit sender worker.

use super::*;
use crate::fake_ip::FakeRouteHint;
use crate::return_path::ReturnFlowTable;
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::time::Duration;

const MAX_DIRECT_FALLBACK_FLOWS: usize = 65_536;
const SECURE_SENDER_QUEUE: usize = 256;

/// The TUN device stopped accepting packets, which ends the transmit loop.
struct TunStopped;

/// A packet's routing inputs, fixed before any FakeIP translation.
struct Outbound {
    destination: IpAddr,
    /// Present when the destination is a live FakeIP address.
    hint: Option<FakeRouteHint>,
}

impl Outbound {
    fn is_fake(&self) -> bool {
        self.hint.is_some()
    }

    /// Bytes the FakeIP envelope adds to the circuit payload.
    fn envelope_len(&self) -> usize {
        if self.is_fake() {
            crate::fake_ip::fake_ip_envelope_len(self.destination)
        } else {
            0
        }
    }

    /// FakeIP traffic carries its fake destination so the exit can track
    /// the return flow.
    fn circuit_payload(&self, packet: Cow<'_, [u8]>) -> Vec<u8> {
        if self.is_fake() {
            crate::fake_ip::encode_fake_ip_envelope(&packet, self.destination)
        } else {
            packet.into_owned()
        }
    }
}

/// The TUN transmit loop and the state it owns.
pub(super) struct Transmitter<F> {
    pub(super) device: TunDevice,
    pub(super) routes: SharedRoutes,
    pub(super) fake_ip: F,
    pub(super) return_flows: ReturnFlowTable,
    pub(super) direct: Option<DirectPath>,
    pub(super) clamp_mss: bool,
    pub(super) senders: SecureSenders,
    pub(super) ptb: PtbLimiter,
    pub(super) circuit_opens: CircuitOpenManager,
    pub(super) metrics: Arc<Observability>,
}

impl<F: FakeIpMode> Transmitter<F> {
    pub(super) async fn run(mut self, cancellation: CancellationToken) {
        let mut buffer = vec![0u8; 65535];
        loop {
            let size = match tokio::select! {
                _ = cancellation.cancelled() => return,
                result = self.device.recv(&mut buffer) => result,
            } {
                Ok(size) => size,
                Err(error) => {
                    tracing::error!(error = %error, "TUN receive stopped");
                    return;
                }
            };
            self.metrics.tun_rx(size);
            if self.transmit(&mut buffer[..size]).await.is_err() {
                return;
            }
        }
    }

    async fn transmit(&mut self, packet: &mut [u8]) -> Result<(), TunStopped> {
        if self.send_return(packet) {
            return Ok(());
        }
        // A direct-fallback FakeIP reply reaches the source TUN without
        // an encrypted return frame. Restore it before ordinary domain
        // routing can mistake the FakeIP destination for a new request.
        if self.fake_ip.restore_direct_return(packet) {
            return write_tun(&self.device, &self.metrics, packet)
                .await
                .map_err(|error| {
                    tracing::error!(%error, "direct-fallback FakeIP return TUN send stopped");
                    TunStopped
                });
        }
        let Some(outbound) = self.classify(packet) else {
            return Ok(());
        };
        let snapshot = self.routes.load();
        match self.select_route(&snapshot, &outbound) {
            Some(RouteSelection::Secure(route)) => self.send_secure(packet, route, outbound).await,
            Some(RouteSelection::Direct) => self.send_direct(packet, outbound, true).await,
            None => self.send_direct(packet, outbound, false).await,
        }
    }

    /// Exit side: a reply to a tracked FakeIP flow goes back over the
    /// circuit its request arrived on. Returns whether the packet was one.
    fn send_return(&self, packet: &mut [u8]) -> bool {
        let Some(translation) = self.return_flows.translate_return(packet) else {
            return false;
        };
        let envelope;
        let payload = match translation.fake_destination {
            Some(fake_destination) => {
                envelope = crate::fake_ip::encode_fake_ip_envelope(packet, fake_destination);
                &envelope
            }
            None => &*packet,
        };
        let target = &translation.target;
        let Some(frame) = self.return_flows.encrypt_return(target, payload) else {
            self.metrics.reject("return_path:no_session");
            return true;
        };
        if let Err(error) = target.link.send_forward(&frame) {
            self.metrics.reject("return_path:send_failed");
            if target.link.should_log_dataplane_warning() {
                tracing::warn!(peer_name = %target.link.peer_name(), peer_identity = %target.link.peer_identity(), error = %error, "return-path DATAGRAM send failed");
            }
        }
        true
    }

    fn classify(&self, packet: &[u8]) -> Option<Outbound> {
        let Some(destination) = IpView::parse(packet).map(|view| view.destination) else {
            self.metrics.reject("packet:unsupported_or_malformed");
            return None;
        };
        let hint = self.fake_ip.route_hint(destination);
        if self.fake_ip.contains_fake_address(destination) && hint.is_none() {
            self.metrics.reject("fake_ip:unknown_or_expired");
            return None;
        }
        Some(Outbound { destination, hint })
    }

    /// Selects a route, asking for circuits towards the candidate exits when
    /// none is healthy.
    fn select_route<'a>(
        &self,
        snapshot: &'a RouteSnapshot,
        outbound: &Outbound,
    ) -> Option<RouteSelection<'a>> {
        let started = Instant::now();
        let selection = snapshot.select_route(outbound.destination, outbound.hint.as_ref());
        self.metrics.route_lookup(started.elapsed());
        if selection.is_none() {
            self.metrics.reject("route:no_healthy_candidate");
            for candidate in
                snapshot.ensure_candidates(outbound.destination, outbound.hint.as_ref())
            {
                self.circuit_opens.request_ensure(candidate);
            }
        }
        selection
    }

    /// Reinjects a packet for direct egress, either because its route
    /// selected direct or, with fallback enabled, because no healthy circuit
    /// route exists.
    async fn send_direct(
        &mut self,
        packet: &mut [u8],
        outbound: Outbound,
        selected: bool,
    ) -> Result<(), TunStopped> {
        let Some(direct) = self
            .direct
            .as_mut()
            .filter(|direct| selected || direct.egress.fallback)
        else {
            if outbound.is_fake() {
                self.metrics.reject("fake_ip:no_healthy_candidate");
            }
            return Ok(());
        };
        if !direct.egress.is_ready() {
            self.metrics.reject("route:direct_not_ready");
            return Ok(());
        }
        let dscp = direct.egress.dscp;
        // A packet that already carries the marker DSCP is a reinjected
        // fallback packet coming back through a local policy route rather
        // than new traffic: dropping it here is what bounds the no-fwmark
        // fallback loop. Healthy overlay traffic is matched before this
        // stage, so a user packet that legitimately uses the marker DSCP is
        // still forwarded over a healthy candidate.
        if packet_dscp(packet) == Some(dscp) {
            self.metrics.reject("route:direct_loop");
            return Ok(());
        }
        // Kernel-generated control traffic such as IPv6 neighbor discovery
        // is not eligible for direct fallback. Filter it before querying
        // conntrack; some kernels reject a tuple for these messages with
        // EINVAL instead of reporting no entry.
        if !outbound.is_fake() && !direct_eligible(outbound.destination) {
            return Ok(());
        }
        let conntrack = &direct.egress.conntrack;
        if let Err(error) = conntrack.delete_default(packet).await {
            self.metrics.reject("route:direct_conntrack_failed");
            tracing::warn!(%error, "failed to delete first-pass conntrack flow; direct fallback packet dropped");
            return Ok(());
        }
        if outbound.is_fake() && !self.fake_ip.translate_outbound_direct(packet) {
            self.metrics.reject("fake_ip:translation_failed");
            return Ok(());
        }
        let Some(destination) = IpView::parse(packet).map(|view| view.destination) else {
            self.metrics.reject("packet:unsupported_or_malformed");
            return Ok(());
        };
        // The kernel generates link-local multicast control traffic (IPv6
        // MLD/NS, IPv4 IGMP/ARP-less probes) for the TUN interface itself.
        // Those destinations are never fake-IP traffic, so reinjecting them
        // would only re-mark and re-route local control packets; leave them
        // to the ordinary drop path.
        if !direct_eligible(destination) {
            return Ok(());
        }
        let Some(flow) = ConntrackFlowKey::parse(packet) else {
            self.metrics.reject("route:direct_conntrack_failed");
            return Ok(());
        };
        if let Some(oldest) = direct.flows.eviction_candidate(&flow).cloned() {
            if let Err(error) = conntrack.delete_fallback(oldest.clone()).await {
                self.metrics.reject("route:direct_capacity_cleanup_failed");
                tracing::warn!(%error, "failed to evict direct fallback conntrack flow; new flow dropped");
                return Ok(());
            }
            direct.flows.remove(&oldest);
        }
        if !set_packet_dscp(packet, dscp) {
            self.metrics.reject("packet:unsupported_or_malformed");
            return Ok(());
        }
        direct.flows.insert(flow.clone());
        if let Err(error) = write_tun(&self.device, &self.metrics, packet).await {
            direct.flows.remove(&flow);
            if let Err(cleanup_error) = conntrack.delete_fallback(flow).await {
                tracing::warn!(error = %cleanup_error, "failed to clean direct fallback flow after TUN send failure");
            }
            self.metrics.reject("route:direct_send_failed");
            tracing::error!(error = %error, "direct fallback TUN reinjection stopped");
            return Err(TunStopped);
        }
        Ok(())
    }

    async fn send_secure(
        &mut self,
        packet: &mut [u8],
        route: &Arc<SecureRoute>,
        outbound: Outbound,
    ) -> Result<(), TunStopped> {
        // The overlay recovered: a flow that fell back to direct egress
        // returns to its circuit once its fallback conntrack entry is gone.
        if let Some(direct) = self.direct.as_mut()
            && let Some(flow) = ConntrackFlowKey::parse(packet)
            && direct.flows.contains(&flow)
        {
            if let Err(error) = direct.egress.conntrack.delete_fallback(flow.clone()).await {
                self.metrics.reject("route:direct_cleanup_failed");
                tracing::warn!(%error, "failed to remove direct fallback flow before overlay recovery");
                return Ok(());
            }
            direct.flows.remove(&flow);
        }
        if !outbound.is_fake() && inspect_packet(packet).is_none() {
            self.metrics.reject("packet:unsupported_or_malformed");
            return Ok(());
        }
        let envelope_len = outbound.envelope_len();
        // Use the live send budget for MSS clamping, not the snapshot-time
        // `binding.mtu` copy. The budget can be tightened by the first-hop
        // fast path (`update_active_link_capacity`) before the next route
        // snapshot rebuilds `binding.mtu`; clamping to the stale copy would
        // advertise an MSS that no longer fits the path, and the subsequent
        // send check (which uses the live budget) would drop the very
        // segments the peer was just told to send. Loading once keeps clamp
        // and drop consistent for this packet.
        let budget = route.send_budget.load(Ordering::Acquire);
        // Save the pre-translation header for PTB: `translate_outbound`
        // rewrites the FakeIP destination to the real upstream address, but
        // the local socket only knows the fake address. A PTB carrying the
        // real address would not match any socket and be ignored. Only a
        // packet over the budget can need one; translation and MSS clamping
        // keep its length.
        let oversized = !user_packet_fits_current_budget(packet.len() + envelope_len, budget);
        let original = (oversized && outbound.is_fake()).then(|| packet.to_vec());
        if outbound.is_fake() && !self.fake_ip.translate_outbound(packet) {
            self.metrics.reject("fake_ip:translation_failed");
            return Ok(());
        }
        let inner_mtu = u16::try_from(budget.saturating_sub(envelope_len)).unwrap_or(u16::MAX);
        clamp_mss_if_enabled(packet, inner_mtu, self.clamp_mss);
        match source_send_rejection(
            route.send_gate.load(Ordering::Acquire),
            packet.len() + envelope_len,
            budget,
        ) {
            None => {
                self.metrics.circuit_tx(&route.exit, packet.len());
                self.metrics.capture(packet);
                self.senders
                    .enqueue(route, outbound.circuit_payload(Cow::Borrowed(packet)));
            }
            Some(SendRejection::ExceedsPathMtu) => {
                let oversized = Oversized {
                    packet,
                    original: original.as_deref().unwrap_or(packet),
                    inner_mtu,
                    budget,
                };
                self.send_oversized(oversized, route, &outbound).await;
            }
            Some(reason) => {
                self.metrics.reject(reason.metric());
                tracing::debug!(exit = %route.exit, packet_bytes = packet.len(), user_ip_capacity = budget, "packet deferred until circuit lease is ready");
            }
        }
        Ok(())
    }

    /// A packet over the live path budget. A TCP super-packet (for example a
    /// GSO coalesced write such as a multi-KB hybrid-KEX reply) can exceed
    /// the budget while each MSS-sized piece would fit, so it is split here
    /// and bulk transfer does not stall while small transfers succeed.
    /// Segmentation success is not counted as a drop; anything else is
    /// dropped with a Packet-Too-Big to the local stack.
    async fn send_oversized(
        &mut self,
        oversized: Oversized<'_>,
        route: &Arc<SecureRoute>,
        outbound: &Outbound,
    ) {
        let Oversized {
            packet,
            original,
            inner_mtu,
            budget,
        } = oversized;
        if let Some(segments) = segment_tcp_gso(packet, inner_mtu) {
            tracing::debug!(exit = %route.exit, packet_bytes = packet.len(), segments = segments.len(), user_ip_capacity = budget, "segmented TCP super-packet to the live budget");
            for segment in segments {
                self.metrics.circuit_tx(&route.exit, segment.len());
                self.metrics.capture(&segment);
                let payload = outbound.circuit_payload(Cow::Owned(segment));
                if !self.senders.enqueue(route, payload) {
                    break;
                }
            }
            return;
        }
        self.metrics.reject(SendRejection::ExceedsPathMtu.metric());
        tracing::warn!(exit = %route.exit, packet_bytes = packet.len(), user_ip_capacity = budget, "packet exceeds current send budget");
        // Tell the local stack to shrink its segments instead of silently
        // dropping every full-size retransmit. This is what unstalls an
        // established TCP connection after the path MTU drops below its
        // negotiated MSS (for example a hybrid-KEX reply that needs full-MSS
        // segments while a smaller classical-KEX reply still fits): without
        // the PTB the sender retries the same oversized size forever when
        // `tcp_mtu_probing` is disabled. The PTB advertises the live
        // effective budget for this route (inner bytes), not the stale
        // snapshot copy. For FakeIP routes the PTB must carry the
        // pre-translation (fake) addresses the local socket knows.
        if self.ptb.ready()
            && let Some(ptb) = build_ptb_for_oversize(original, inner_mtu)
        {
            self.ptb.sent();
            if let Err(error) = write_tun(&self.device, &self.metrics, &ptb).await {
                tracing::warn!(%error, "PTB TUN send failed");
            }
        }
    }
}

/// Writes a packet back into the local stack.
async fn write_tun(
    device: &TunDevice,
    metrics: &Observability,
    packet: &[u8],
) -> std::io::Result<()> {
    metrics.capture(packet);
    device.send(packet).await?;
    metrics.tun_tx(packet.len());
    Ok(())
}

/// An oversized packet with the live budget it was checked against.
struct Oversized<'a> {
    /// The packet as it would leave on the circuit.
    packet: &'a [u8],
    /// The packet as the local stack sent it, before FakeIP translation.
    original: &'a [u8],
    /// The budget left for the inner packet after the FakeIP envelope.
    inner_mtu: u16,
    budget: usize,
}

/// Rate-limits ICMP Packet-Too-Big messages generated for oversized TUN
/// packets. Without a limit a local sender emitting a burst of oversized
/// packets (or an attacker spoofing source addresses via raw sockets) could
/// turn the TUN into a PTB amplifier. One PTB per 200ms is ample for PMTUD
/// (which needs one per RTT) while bounding amplification to 5/sec.
#[derive(Default)]
pub(super) struct PtbLimiter {
    last: Option<Instant>,
}

impl PtbLimiter {
    const INTERVAL: Duration = Duration::from_millis(200);

    fn ready(&self) -> bool {
        self.last
            .is_none_or(|last| last.elapsed() >= Self::INTERVAL)
    }

    fn sent(&mut self) {
        self.last = Some(Instant::now());
    }
}

/// Direct egress together with the fallback flows the transmit loop has
/// reinjected through it.
pub(super) struct DirectPath {
    egress: DirectEgress,
    flows: DirectFlows,
}

impl DirectPath {
    pub(super) fn new(egress: DirectEgress) -> Self {
        Self {
            egress,
            flows: DirectFlows::default(),
        }
    }
}

/// Direct-fallback flows in insertion order, so a full table evicts the
/// oldest flow in O(log N), not via an O(N) scan or a hash-random victim an
/// attacker could churn.
#[derive(Default)]
struct DirectFlows {
    sequences: HashMap<ConntrackFlowKey, u64>,
    order: BTreeMap<u64, ConntrackFlowKey>,
    last_sequence: u64,
}

impl DirectFlows {
    fn contains(&self, flow: &ConntrackFlowKey) -> bool {
        self.sequences.contains_key(flow)
    }

    /// The oldest flow, when the table is full and `flow` is not yet tracked.
    fn eviction_candidate(&self, flow: &ConntrackFlowKey) -> Option<&ConntrackFlowKey> {
        if self.contains(flow) || self.sequences.len() < MAX_DIRECT_FALLBACK_FLOWS {
            return None;
        }
        self.order.values().next()
    }

    /// Starts tracking `flow`. Repeat packets keep their sequence: minting a
    /// fresh one would orphan order entries and let eviction delete a live
    /// flow's conntrack entry from under it.
    fn insert(&mut self, flow: ConntrackFlowKey) {
        if let Entry::Vacant(entry) = self.sequences.entry(flow) {
            self.last_sequence = self.last_sequence.wrapping_add(1).max(1);
            self.order.insert(self.last_sequence, entry.key().clone());
            entry.insert(self.last_sequence);
        }
    }

    fn remove(&mut self, flow: &ConntrackFlowKey) {
        if let Some(sequence) = self.sequences.remove(flow) {
            self.order.remove(&sequence);
        }
    }
}

/// Per-exit bounded queues, each drained by its own sender worker.
pub(super) struct SecureSenders {
    workers: HashMap<String, mpsc::Sender<QueuedSecurePacket>>,
    circuit_opens: CircuitOpenManager,
    cancellation: CancellationToken,
    metrics: Arc<Observability>,
    supervisor: DaemonSupervisor,
}

impl SecureSenders {
    pub(super) fn new(
        circuit_opens: CircuitOpenManager,
        cancellation: CancellationToken,
        metrics: Arc<Observability>,
        supervisor: DaemonSupervisor,
    ) -> Self {
        Self {
            workers: HashMap::new(),
            circuit_opens,
            cancellation,
            metrics,
            supervisor,
        }
    }

    /// Queues a circuit payload for `route`; a full queue drops it.
    fn enqueue(&mut self, route: &Arc<SecureRoute>, payload: Vec<u8>) -> bool {
        if !self.workers.contains_key(&route.exit) {
            let (sender, receiver) = mpsc::channel(SECURE_SENDER_QUEUE);
            self.supervisor.spawn_background(run_secure_sender_worker(
                receiver,
                self.circuit_opens.clone(),
                self.cancellation.clone(),
                self.metrics.clone(),
                self.supervisor.clone(),
            ));
            self.workers.insert(route.exit.clone(), sender);
        }
        let queued = QueuedSecurePacket {
            packet: payload,
            route: route.clone(),
        };
        if self.workers[&route.exit].try_send(queued).is_err() {
            self.metrics.reject("queue:send_drop");
            tracing::debug!(exit = %route.exit, "bounded secure sender queue is full");
            return false;
        }
        true
    }
}

/// Outbound queue item: a circuit payload and the binding it was routed
/// with, shared with the route snapshot.
pub(super) struct QueuedSecurePacket {
    pub(super) packet: Vec<u8>,
    pub(super) route: Arc<SecureRoute>,
}

/// The sender session of the circuit a worker currently serves. A worker
/// serves one exit and a successful rebuild changes both the lease epoch and
/// circuit id, so one slot is enough: queued packets of the old lease are
/// rejected by the send gate before they reach it, and repeated circuit
/// reconstruction cannot grow a cache.
struct CircuitSession {
    lease_epoch: u64,
    circuit_id: CircuitId,
    link_instance: u64,
    session: crypto::SenderSession,
}

impl CircuitSession {
    fn new(route: &SecureRoute) -> Self {
        Self {
            lease_epoch: route.lease_epoch,
            circuit_id: route.circuit_id,
            link_instance: route.link.instance(),
            session: crypto::SenderSession::from_key(route.circuit_id, route.data_key),
        }
    }

    fn serves(&self, route: &SecureRoute) -> bool {
        self.lease_epoch == route.lease_epoch
            && self.circuit_id == route.circuit_id
            && self.link_instance == route.link.instance()
    }
}

pub(super) fn set_binding_health(
    healthy: &AtomicBool,
    next: bool,
    circuit_opens: &CircuitOpenManager,
) -> bool {
    let changed = healthy.swap(next, Ordering::Relaxed) != next;
    if changed {
        circuit_opens.request_reconcile();
    }
    changed
}

pub(super) async fn run_secure_sender_worker(
    mut receiver: mpsc::Receiver<QueuedSecurePacket>,
    circuit_opens: CircuitOpenManager,
    cancellation: CancellationToken,
    metrics: Arc<Observability>,
    supervisor: DaemonSupervisor,
) {
    tracing::info!("secure sender worker started");
    let mut current = None::<CircuitSession>;
    while let Some(QueuedSecurePacket { packet, route }) = tokio::select! {
        _ = cancellation.cancelled() => return,
        packet = receiver.recv() => packet,
    } {
        let SecureRoute {
            exit,
            link,
            healthy,
            send_gate,
            send_budget,
            ..
        } = &*route;
        if let Some(reason) = secure_sender_rejection(
            send_gate.load(Ordering::Acquire),
            packet.len(),
            send_budget.load(Ordering::Acquire),
        ) {
            metrics.reject(reason.metric());
            continue;
        }
        let session = match &mut current {
            Some(session) if session.serves(&route) => session,
            slot => slot.insert(CircuitSession::new(&route)),
        };
        let frame = match session.session.encrypt(&packet) {
            Ok(frame) => Some(frame),
            Err(error) => {
                metrics.reject("session:sequence_exhausted");
                tracing::warn!(%exit, error = %error, "circuit data sequence exhausted");
                circuit_opens.request_rebuild(exit);
                None
            }
        };
        let Some(frame) = frame else {
            continue;
        };
        let mut backpressure_retries = 0;
        loop {
            // The packet may have waited in the queue or during a previous
            // retry while the active path budget was reduced.  Re-read both
            // gates immediately before every carrier attempt, including the
            // first attempt after encryption.
            if let Some(reason) = secure_sender_rejection(
                send_gate.load(Ordering::Acquire),
                packet.len(),
                send_budget.load(Ordering::Acquire),
            ) {
                metrics.reject(reason.metric());
                break;
            }
            match link.send_forward(frame) {
                Ok(()) => {
                    link.set_healthy(true);
                    set_binding_health(healthy.as_ref(), link.is_healthy(), &circuit_opens);
                    break;
                }
                Err(LinkError::DatagramTooLarge { .. }) => {
                    metrics.reject("packet:exceeds_datagram_limit");
                    break;
                }
                Err(LinkError::AdmissionRejected) => {
                    // Priority/queue admission is local backpressure, not a
                    // Link failure. Drop this frame and let the next queued
                    // frame try again without triggering circuit recovery.
                    metrics.reject("queue:admission_rejected");
                    break;
                }
                Err(error)
                    if is_transient_datagram_backpressure(&error) && backpressure_retries < 64 =>
                {
                    backpressure_retries += 1;
                    // A full kernel/QUIC transmit queue is normal under load.
                    // Wait for the sender to make progress instead of marking
                    // the route unhealthy and forcing circuit reconstruction.
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                Err(error) => {
                    link.set_healthy(false);
                    // Only schedule one cool-down when flipping healthy → unhealthy.
                    // Sustained send failures must not accumulate timer tasks.
                    if set_binding_health(healthy.as_ref(), false, &circuit_opens) {
                        let healthy_reset = healthy.clone();
                        let reset_opens = circuit_opens.clone();
                        let reset_link = link.clone();
                        supervisor.spawn_background(async move {
                            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                            // Route snapshots are rebuilt on every health edge.
                            // Restoring only the old snapshot's binding would
                            // leave newly built bindings unhealthy forever.
                            // A disconnected Link must remain unhealthy: this
                            // timer belongs to the old instance and must not
                            // revive a path while reconnect is in progress.
                            if !reset_link.is_closed() {
                                reset_link.set_healthy(true);
                                set_binding_health(
                                    healthy_reset.as_ref(),
                                    reset_link.is_healthy(),
                                    &reset_opens,
                                );
                            }
                        });
                    }
                    tracing::warn!(%exit, error = %error, "QUIC DATAGRAM send failed; route marked unhealthy");
                    break;
                }
            }
        }
    }
}

pub(super) fn is_transient_datagram_backpressure(error: &LinkError) -> bool {
    matches!(error, LinkError::WouldBlock)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn flow(index: u32) -> ConntrackFlowKey {
        let mut packet = vec![0_u8; 28];
        packet[0] = 0x45;
        packet[9] = crate::packet::UDP;
        packet[12..16].copy_from_slice(&[10, 64, 0, 1]);
        packet[16..20].copy_from_slice(&[198, 51, (index >> 16) as u8, 7]);
        packet[20..22].copy_from_slice(&(index as u16).to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        ConntrackFlowKey::parse(&packet).unwrap()
    }

    #[test]
    fn direct_flows_evict_in_insertion_order_once_full() {
        let capacity = MAX_DIRECT_FALLBACK_FLOWS as u32;
        let mut flows = DirectFlows::default();
        for index in 0..capacity {
            assert!(flows.eviction_candidate(&flow(index)).is_none());
            flows.insert(flow(index));
        }
        // A tracked flow never needs room, and a repeat packet keeps its
        // original position.
        flows.insert(flow(0));
        assert!(flows.eviction_candidate(&flow(0)).is_none());
        assert_eq!(flows.eviction_candidate(&flow(capacity)), Some(&flow(0)));

        flows.remove(&flow(0));
        assert!(!flows.contains(&flow(0)));
        assert!(flows.eviction_candidate(&flow(capacity)).is_none());
        flows.insert(flow(capacity));
        assert_eq!(flows.eviction_candidate(&flow(0)), Some(&flow(1)));
    }

    #[tokio::test]
    async fn binding_health_edges_wake_route_refresh_without_duplicate_notifications() {
        let opens = CircuitOpenManager::default();
        let healthy = AtomicBool::new(true);

        let generation = opens.active_generation();
        assert!(!set_binding_health(&healthy, true, &opens));
        assert_eq!(opens.active_generation(), generation);

        assert!(set_binding_health(&healthy, false, &opens));
        tokio::time::timeout(
            std::time::Duration::from_millis(10),
            opens.wait_active_change(generation),
        )
        .await
        .expect("a binding health failure must wake route refresh");

        let unhealthy_generation = opens.active_generation();
        assert!(!set_binding_health(&healthy, false, &opens));
        assert_eq!(opens.active_generation(), unhealthy_generation);

        assert!(set_binding_health(&healthy, true, &opens));
        tokio::time::timeout(
            std::time::Duration::from_millis(10),
            opens.wait_active_change(unhealthy_generation),
        )
        .await
        .expect("binding health recovery must wake route refresh");
    }
}
