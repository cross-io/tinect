//! Per-Link-epoch topology synchronization state shared across daemon tasks.

use crate::{identity::NodeId, topology::LinkStateAdvertisement};
use std::{
    collections::{BTreeMap, HashSet},
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::sync::Mutex;

pub(super) const MAX_PENDING_TOPOLOGY_DELTAS: usize = 4096;

/// RFC-0016 synchronization state of one registered Link.
///
/// The Link's control handler drives it, while Delta fanout, the
/// advertisement worker and circuit resolution read or invalidate it. Every
/// registration starts a fresh session, so a replacement Link can never
/// inherit readiness or pending Deltas from an old epoch.
#[derive(Default)]
pub(crate) struct TopologySyncSession {
    inbound_synced: AtomicBool,
    outbound_acked: AtomicBool,
    delta_outbox: Mutex<TopologyDeltaOutbox>,
}

impl TopologySyncSession {
    /// A Link becomes eligible for topology-derived routing only after the
    /// current epoch has completed both directions of RFC-0016's initial
    /// Snapshot exchange.
    pub(crate) fn is_ready(&self) -> bool {
        self.inbound_synced.load(Ordering::Acquire) && self.outbound_acked.load(Ordering::Acquire)
    }
    pub(crate) fn mark_snapshot_received(&self) -> bool {
        self.inbound_synced.store(true, Ordering::Release);
        self.is_ready()
    }
    pub(crate) fn mark_snapshot_acknowledged(&self) -> bool {
        self.outbound_acked.store(true, Ordering::Release);
        self.is_ready()
    }
    pub(crate) fn mark_inbound_unsynchronized(&self) {
        self.inbound_synced.store(false, Ordering::Release);
    }
    pub(crate) fn mark_outbound_unsynchronized(&self) {
        self.outbound_acked.store(false, Ordering::Release);
    }
    pub(crate) fn mark_unsynchronized(&self) {
        self.mark_inbound_unsynchronized();
        self.mark_outbound_unsynchronized();
    }
    /// Queue only the newest LSA for each origin while this Link is
    /// synchronizing. The control handler flushes it after TopologyReady, so
    /// a Delta can never overtake the Snapshot that must establish the epoch.
    pub(crate) async fn queue_deltas(&self, advertisements: Vec<LinkStateAdvertisement>) -> bool {
        self.delta_outbox.lock().await.enqueue(advertisements)
    }
    pub(crate) async fn take_deltas(&self) -> Vec<LinkStateAdvertisement> {
        self.delta_outbox.lock().await.take()
    }
    pub(crate) async fn clear_deltas(&self) {
        self.delta_outbox.lock().await.take();
    }

    /// Complete both directions of the initial exchange.
    #[cfg(test)]
    pub(crate) fn mark_synchronized(&self) {
        self.mark_snapshot_received();
        self.mark_snapshot_acknowledged();
    }
}

#[derive(Debug, Default)]
struct TopologyDeltaOutbox {
    /// The newest Delta for every origin that changed after the active
    /// Snapshot was fixed.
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

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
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

    #[tokio::test]
    async fn readiness_needs_both_directions_and_unsynchronized_resets_it() {
        let session = TopologySyncSession::default();
        assert!(!session.is_ready());
        assert!(!session.mark_snapshot_acknowledged());
        assert!(session.mark_snapshot_received());
        assert!(session.is_ready());
        session.mark_unsynchronized();
        assert!(!session.is_ready());
        assert!(!session.mark_snapshot_received());
        assert!(session.queue_deltas(vec![advertisement(1, 1)]).await);
        assert_eq!(session.take_deltas().await.len(), 1);
        assert!(session.queue_deltas(vec![advertisement(1, 2)]).await);
        session.clear_deltas().await;
        assert!(session.take_deltas().await.is_empty());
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
