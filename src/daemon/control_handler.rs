//! The per-Link control worker.
//!
//! [`ControlHandler`] owns one Link's control stream. It drives that Link's
//! side of the RFC-0016 topology exchange and dispatches every other control
//! message to the handler for its kind. Protocol helpers shared with Circuit
//! reconciliation are imported through the daemon boundary, while wire formats
//! remain defined by `control`.

use super::physical_dispatch::{
    spawn_capacity_event_listener, spawn_physical_dispatcher, spawn_relay_worker,
};
use super::support::{mark_current_link, mark_link};
use crate::link::LinkHandle;
use crate::{
    carrier,
    circuit::Router,
    control::{ControlMessage, OpenRejectReason, SignedBy, TopologySyncMode},
    daemon::runtime::{LinkRegistry, Runtime},
    task::DaemonSupervisor,
};
use std::{ops::ControlFlow, sync::Arc, time::Instant};
use topology::TopologyExchange;

mod circuit;
mod helpers;
mod topology;
pub(crate) use helpers::*;

#[derive(Clone)]
pub(crate) struct ControlHandlerContext {
    pub(crate) router: Arc<Router>,
    pub(crate) runtime: Runtime,
    pub(crate) identity: Arc<ed25519_dalek::SigningKey>,
    pub(crate) supervisor: DaemonSupervisor,
}

pub(crate) fn spawn_control_handler(link: Arc<carrier::Link>, context: ControlHandlerContext) {
    let ControlHandlerContext {
        router,
        runtime,
        identity,
        supervisor,
    } = context;
    spawn_physical_dispatcher(link.clone(), supervisor.clone());
    spawn_capacity_event_listener(&link, runtime.circuits.opens.clone(), supervisor.clone());
    if !router.has_secure_dataplane() {
        let next_hop = {
            let router = router.clone();
            let arrival = link.instance();
            move |circuit_id| router.next_hop(arrival, circuit_id)
        };
        spawn_relay_worker(link.clone(), next_hop, identity.clone(), supervisor.clone());
    }
    supervisor.spawn_background(
        ControlHandler {
            link,
            router,
            runtime,
            identity,
            topology: TopologyExchange::default(),
        }
        .run(),
    );
}

/// One Link's control worker and the per-Link context its message handlers
/// share.
struct ControlHandler {
    link: Arc<carrier::Link>,
    router: Arc<Router>,
    runtime: Runtime,
    identity: Arc<ed25519_dalek::SigningKey>,
    topology: TopologyExchange,
}

/// Why the control worker woke up without a message.
enum Wakeup {
    Closed,
    /// The in-flight inbound Snapshot assembly missed its deadline.
    ReassemblyExpired,
    /// The outbound Snapshot was not acknowledged in time.
    AckTimeout,
}

impl ControlHandler {
    async fn run(mut self) {
        self.send_initial_snapshot().await;
        loop {
            if self.flush_topology_deltas().await.is_break() {
                break;
            }
            let flow = match self.next_message().await {
                Ok(message) => self.handle(message).await,
                Err(Wakeup::Closed) => break,
                Err(Wakeup::ReassemblyExpired) => {
                    self.prune_expired_snapshots().await;
                    ControlFlow::Continue(())
                }
                Err(Wakeup::AckTimeout) => self.recover_unacknowledged_snapshot().await,
            };
            if flow.is_break() {
                break;
            }
        }
        self.release().await;
    }

    /// Receive the next control message, bounded by the earliest topology
    /// deadline. The outbound ACK deadline wins a tie with the reassembly
    /// deadline, and a message that is already available wins over both.
    async fn next_message(&self) -> Result<ControlMessage, Wakeup> {
        let reassembly = self.topology.next_reassembly_deadline();
        let expiry = match (self.topology.ack_deadline(), reassembly) {
            (Some(ack), Some(reassembly)) if reassembly < ack => {
                Some((reassembly, Wakeup::ReassemblyExpired))
            }
            (Some(ack), _) => Some((ack, Wakeup::AckTimeout)),
            (None, reassembly) => reassembly.map(|deadline| (deadline, Wakeup::ReassemblyExpired)),
        };
        let received = match expiry {
            Some((deadline, wakeup)) => match tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.link.recv_control(),
            )
            .await
            {
                Ok(received) => received,
                Err(_) => return Err(wakeup),
            },
            None => self.link.recv_control().await,
        };
        received.map_err(|error| {
            let reason = self.link.close_reason();
            tracing::info!(peer_name = %self.link.peer, peer_identity = %self.link.peer_identity, error = %error, close_reason = ?reason, "control stream closed");
            Wakeup::Closed
        })
    }

    async fn handle(&mut self, message: ControlMessage) -> ControlFlow<()> {
        match message {
            ControlMessage::TopologySync {
                mode: TopologySyncMode::Delta,
                advertisements,
                ..
            } => self.on_topology_delta(advertisements).await,
            ControlMessage::TopologySync {
                mode: TopologySyncMode::Snapshot,
                sync_id,
                chunk_index,
                chunk_count,
                advertisements,
            } => {
                return self
                    .on_snapshot_chunk(sync_id, chunk_index, chunk_count, advertisements)
                    .await;
            }
            ControlMessage::TopologySyncAck { sync_id } => self.on_snapshot_ack(sync_id),
            ControlMessage::TopologySyncRequest { reason } => {
                return self.on_snapshot_request(reason).await;
            }
            ControlMessage::Open(request) => self.on_open(&request).await,
            ref message @ ControlMessage::OpenAck {
                circuit_id,
                signed_by: SignedBy { public_key, .. },
                ..
            } => self.on_open_ack(message, circuit_id, &public_key).await,
            ref message @ ControlMessage::OpenReject {
                circuit_id,
                retryable,
                reason_code,
                signed_by: SignedBy { public_key, .. },
                ..
            } => {
                self.on_open_reject(message, circuit_id, retryable, reason_code, &public_key)
                    .await
            }
            ref message @ ControlMessage::CircuitClose {
                circuit_id,
                counter,
                signed_by: SignedBy { public_key, .. },
                ..
            } => {
                self.on_circuit_close(message, circuit_id, counter, &public_key)
                    .await
            }
            ref message @ ControlMessage::CircuitRenew {
                circuit_id,
                counter,
                signed_by: SignedBy { public_key, .. },
                ..
            } => {
                self.on_circuit_renew(message, circuit_id, counter, &public_key)
                    .await
            }
            ref message @ ControlMessage::CircuitRenewAck {
                circuit_id,
                counter,
                signed_by: SignedBy { public_key, .. },
                ..
            } => {
                self.on_circuit_renew_ack(message, circuit_id, counter, &public_key)
                    .await
            }
            ref message @ ControlMessage::CircuitBroken {
                circuit_id,
                reason_code,
                signed_by: SignedBy { public_key, .. },
                ..
            } => {
                self.on_circuit_broken(message, circuit_id, reason_code, &public_key)
                    .await
            }
            ControlMessage::Ping => {
                let _ = self.link.send_control(&ControlMessage::Pong).await;
            }
            ControlMessage::Pong => {}
            ControlMessage::FecReport(report) => self.on_fec_report(report).await,
        }
        ControlFlow::Continue(())
    }

    async fn on_fec_report(&self, report: crate::fec::FecReport) {
        let link = &self.link;
        let (message, error) = match link.apply_fec_report(report) {
            carrier::FecReportHealth::Degraded => (
                "FEC data-plane loss threshold reached; Link marked unhealthy",
                Some("FEC data-plane loss threshold reached".to_owned()),
            ),
            carrier::FecReportHealth::Recovered => {
                ("FEC data-plane health recovered; Link marked healthy", None)
            }
            carrier::FecReportHealth::Unchanged => return,
        };
        tracing::warn!(
            peer_name = %link.peer,
            peer_identity = %link.peer_identity,
            "{message}"
        );
        let current = self
            .runtime
            .links
            .lock()
            .get(&link.peer)
            .is_some_and(|current| current.instance() == link.instance());
        if current {
            mark_link(&self.runtime.state, &link.peer, link.is_healthy(), error).await;
            self.runtime.circuits.opens.request_reconcile();
        }
    }

    /// Release every resource tied to this Link once its control stream
    /// stopped.
    async fn release(self) {
        let link = &self.link;
        let links = &self.runtime.links;
        let broken = self.runtime.circuits.release_link(&self.router, link);
        notify_broken(links, self.identity.as_ref(), broken).await;
        // Inbound Links do not have the outbound connector's `wait_closed`
        // task. Remove only this instance: a reconnect may already have
        // replaced it in the registry while this old handler was unwinding.
        let removed = {
            let mut registered = links.lock();
            registered
                .get(&link.peer)
                .is_some_and(|current| current.instance() == link.instance())
                && registered.remove(&link.peer).is_some()
        };
        if removed {
            mark_current_link(
                &self.runtime.state,
                links,
                &link.peer,
                link.instance(),
                false,
                Some("QUIC connection closed".into()),
                &self.runtime.circuits.opens,
            )
            .await;
            tracing::info!(peer_name = %link.peer, peer_identity = %link.peer_identity, instance = link.instance(), "inbound QUIC link removed after close");
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests;
