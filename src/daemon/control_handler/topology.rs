//! The control handler's side of one Link's RFC-0016 topology exchange.

use super::ControlHandler;
use crate::daemon::support::{
    MAX_TOPOLOGY_SNAPSHOT_BYTES, MAX_TOPOLOGY_SNAPSHOT_CHUNKS, MAX_TOPOLOGY_SNAPSHOT_LSAS,
    MAX_TOPOLOGY_SNAPSHOT_NEIGHBORS, MAX_TOPOLOGY_SNAPSHOT_RECOVERY_ATTEMPTS,
    RECENT_COMPLETED_TOPOLOGY_SNAPSHOTS, RECENT_SUPERSEDED_TOPOLOGY_SNAPSHOTS,
    topology_snapshot_ack_timeout, topology_snapshot_reassembly_timeout,
};
use crate::daemon::topology_sync::{
    PendingSnapshot, SnapshotAssembly, SnapshotRecoveryReason, TopologyRxState, TopologySyncState,
    fanout_topology_delta, request_topology_snapshot_recovery, send_current_topology_snapshot,
    send_topology_delta, send_topology_snapshot_ack, topology_sync_chunk_bytes,
};
use crate::{
    dataplane,
    topology::{LinkStateAdvertisement, TopologyApplyResult},
};
use std::{
    collections::{HashMap, VecDeque},
    ops::ControlFlow,
    time::Instant,
};

/// Handler-local RFC-0016 state: the two direction state machines, the single
/// in-flight inbound Snapshot assembly with its bounded windows of completed
/// and superseded sync IDs, and the outbound Snapshot awaiting its ACK.
pub(crate) struct TopologyExchange {
    pub(crate) state: TopologySyncState,
    pub(crate) assemblies: HashMap<u64, SnapshotAssembly>,
    completed: VecDeque<u64>,
    pub(crate) superseded: VecDeque<u64>,
    last_request: Option<Instant>,
    recovery_attempts: u8,
    pending: Option<PendingSnapshot>,
}

impl Default for TopologyExchange {
    fn default() -> Self {
        Self {
            state: TopologySyncState::new(),
            assemblies: HashMap::new(),
            completed: VecDeque::with_capacity(RECENT_COMPLETED_TOPOLOGY_SNAPSHOTS),
            superseded: VecDeque::with_capacity(RECENT_SUPERSEDED_TOPOLOGY_SNAPSHOTS),
            last_request: None,
            recovery_attempts: 0,
            pending: None,
        }
    }
}

impl TopologyExchange {
    pub(crate) fn ack_deadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|pending| pending.deadline)
    }

    pub(crate) fn next_reassembly_deadline(&self) -> Option<Instant> {
        self.assemblies
            .values()
            .filter_map(|assembly| {
                assembly
                    .started
                    .checked_add(topology_snapshot_reassembly_timeout())
            })
            .min()
    }

    pub(crate) fn remember_superseded(&mut self, sync_id: u64) {
        if self.superseded.contains(&sync_id) {
            return;
        }
        if self.superseded.len() == RECENT_SUPERSEDED_TOPOLOGY_SNAPSHOTS {
            self.superseded.pop_front();
        }
        self.superseded.push_back(sync_id);
    }

    /// Keep only `sync_id`'s assembly; every other one is superseded.
    pub(crate) fn retain_assembly(&mut self, sync_id: u64) {
        for superseded in self
            .assemblies
            .keys()
            .copied()
            .filter(|candidate| *candidate != sync_id)
            .collect::<Vec<_>>()
        {
            self.remember_superseded(superseded);
        }
        self.assemblies.retain(|candidate, _| *candidate == sync_id);
    }

    /// Drop the receive direction back to awaiting a Snapshot. Every retained
    /// assembly and the rejected `sync_id`, if any, become superseded.
    pub(crate) fn invalidate_receive(&mut self, sync_id: Option<u64>) {
        for superseded in self.assemblies.keys().copied().collect::<Vec<_>>() {
            self.remember_superseded(superseded);
        }
        self.assemblies.clear();
        if let Some(sync_id) = sync_id {
            self.remember_superseded(sync_id);
        }
        self.state.invalidate_rx();
    }

    /// Supersede every assembly whose reassembly deadline has passed.
    /// Returns whether any expired.
    pub(crate) fn prune_expired_assemblies(&mut self) -> bool {
        let now = Instant::now();
        let expired = self
            .assemblies
            .iter()
            .filter_map(|(sync_id, assembly)| {
                (!assembly
                    .started
                    .checked_add(topology_snapshot_reassembly_timeout())
                    .is_some_and(|deadline| deadline > now))
                .then_some(*sync_id)
            })
            .collect::<Vec<_>>();
        for sync_id in &expired {
            self.remember_superseded(*sync_id);
            self.assemblies.remove(sync_id);
        }
        !expired.is_empty()
    }

    fn record_completed(&mut self, sync_id: u64) {
        if self.completed.len() == RECENT_COMPLETED_TOPOLOGY_SNAPSHOTS {
            self.completed.pop_front();
        }
        self.completed.push_back(sync_id);
    }

    fn recovery_budget_exhausted(&self) -> bool {
        self.recovery_attempts >= MAX_TOPOLOGY_SNAPSHOT_RECOVERY_ATTEMPTS
    }
}

impl ControlHandler {
    pub(super) async fn send_initial_snapshot(&mut self) {
        self.send_snapshot(
            "initial reliable topology snapshot send failed",
            "topology snapshot initial send failed",
        )
        .await;
    }

    /// Fix and send a fresh outbound Snapshot, then await its ACK. When the
    /// send fails, log `failure`, close the Link with `close_reason` and
    /// return `None`.
    async fn send_snapshot(&mut self, failure: &str, close_reason: &str) -> Option<u64> {
        let link = &self.link;
        let exchange = &mut self.topology;
        exchange.state.begin_sending();
        match send_current_topology_snapshot(link, &self.runtime.topology).await {
            Ok(sync_id) => {
                exchange.recovery_attempts = exchange.recovery_attempts.saturating_add(1);
                exchange.state.begin_snapshot(sync_id);
                exchange.pending = Some(PendingSnapshot {
                    sync_id,
                    deadline: Instant::now() + topology_snapshot_ack_timeout(),
                });
                Some(sync_id)
            }
            Err(error) => {
                tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, error = %error, "{failure}");
                link.close(close_reason);
                exchange.pending = None;
                None
            }
        }
    }

    /// Send the Deltas queued while this Link synchronized, once both
    /// directions are ready and no Snapshot awaits its ACK.
    pub(super) async fn flush_topology_deltas(&mut self) -> ControlFlow<()> {
        let link = &self.link;
        while self.topology.pending.is_none() && self.topology.state.ready() && self.sync.is_ready()
        {
            let deltas = self.sync.take_deltas().await;
            if deltas.is_empty() {
                break;
            }
            if let Err(error) = send_topology_delta(link, deltas).await {
                tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, error = %error, "reliable topology Delta flush failed");
                self.sync.mark_unsynchronized();
                link.close("reliable topology Delta flush failed");
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    /// Invalidate the receive direction and ask the peer for a new Snapshot.
    async fn refuse_snapshot(&mut self, sync_id: Option<u64>, reason: SnapshotRecoveryReason) {
        self.topology.invalidate_receive(sync_id);
        request_topology_snapshot_recovery(
            &self.link,
            &self.sync,
            &mut self.topology.last_request,
            reason,
        )
        .await;
    }

    pub(super) async fn prune_expired_snapshots(&mut self) {
        if self.topology.prune_expired_assemblies() {
            request_topology_snapshot_recovery(
                &self.link,
                &self.sync,
                &mut self.topology.last_request,
                SnapshotRecoveryReason::ReassemblyTimeout,
            )
            .await;
            self.topology.invalidate_receive(None);
        }
    }

    pub(super) async fn recover_unacknowledged_snapshot(&mut self) -> ControlFlow<()> {
        let link = &self.link;
        self.topology.state.invalidate_tx();
        self.sync.mark_outbound_unsynchronized();
        if self.topology.recovery_budget_exhausted() {
            tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, link_instance = link.instance(), sync_id = self.topology.pending.as_ref().map(|pending| pending.sync_id), "topology snapshot recovery budget exhausted");
            link.close("topology_sync_recovery_budget_exhausted");
            return ControlFlow::Break(());
        }
        self.sync.clear_deltas().await;
        self.send_snapshot(
            "topology snapshot recovery send failed",
            "topology snapshot recovery send failed",
        )
        .await;
        ControlFlow::Continue(())
    }

    pub(super) async fn on_topology_delta(&mut self, advertisements: Vec<LinkStateAdvertisement>) {
        // RFC-0016: the peer only flushes Deltas after its own full
        // readiness, which already implies our inbound baseline was applied
        // and ACKed. Gate only on the RX state machine: requiring
        // `sync.is_ready()` here would additionally demand our own
        // outbound Snapshot ACK, but that ACK and the peer's Delta travel on
        // different QUIC uni streams whose arrival order is not guaranteed,
        // so a legitimate Delta could spuriously invalidate RX and burn the
        // peer's recovery budget (RFC-0016 permits Deltas to arrive and be
        // applied even before the Snapshot completes).
        if !self.topology.state.can_apply_delta() {
            self.refuse_snapshot(None, SnapshotRecoveryReason::DeltaWithoutBaseline)
                .await;
            return;
        }
        let result =
            dataplane::apply_topology(self.link.as_ref(), advertisements, &self.runtime.topology)
                .await;
        if !result.fanout.is_empty() {
            fanout_topology_delta(self.link.instance(), result.fanout, &self.runtime.links).await;
        }
        if result.generation_changed {
            self.runtime.circuits.opens.request_reconcile();
        }
    }

    pub(super) async fn on_snapshot_chunk(
        &mut self,
        sync_id: u64,
        chunk_index: u16,
        chunk_count: u16,
        advertisements: Vec<LinkStateAdvertisement>,
    ) -> ControlFlow<()> {
        // A message can win the select at the same instant as the reassembly
        // deadline. Prune first so an expired ID is suppressed before its
        // late chunk can be mistaken for a fresh transfer.
        self.prune_expired_snapshots().await;
        if self.topology.completed.contains(&sync_id) {
            // The sender may be retransmitting because the first ACK was
            // lost. Re-ACK an already applied snapshot instead of silently
            // extending the sender's recovery loop.
            self.reacknowledge_snapshot(sync_id).await;
            return ControlFlow::Continue(());
        }
        if self.topology.superseded.contains(&sync_id) {
            // A late chunk from a transfer that was superseded by a newer
            // Snapshot must not reset the newer RX assembly.
            tracing::debug!(peer_name = %self.link.peer, peer_identity = %self.link.peer_identity, sync_id, "ignored superseded reliable topology snapshot chunk");
            return ControlFlow::Continue(());
        }
        if self.topology.state.is_stale_snapshot(sync_id) {
            // The completed-ID window is intentionally bounded. Once an old
            // completed ID falls out of that window, the receive watermark
            // still keeps its delayed chunks from being accepted as a fresh
            // Snapshot. Check this before replacing a newer in-flight
            // assembly.
            tracing::debug!(peer_name = %self.link.peer, peer_identity = %self.link.peer_identity, sync_id, "ignored stale reliable topology snapshot chunk");
            return ControlFlow::Continue(());
        }
        if matches!(
            self.topology.state.rx,
            TopologyRxState::Assembling { sync_id: current } if current != sync_id
        ) {
            // A newer transfer takes over the single RX assembly slot
            // immediately. The current chunk is valid input for the
            // replacement and must not be dropped while asking for another
            // recovery.
            self.topology.invalidate_receive(None);
        }
        if !self.topology.state.begin_receive(sync_id) {
            // Applying is synchronous from this handler's perspective, so
            // this is only a defensive recovery path for an impossible state.
            self.refuse_snapshot(Some(sync_id), SnapshotRecoveryReason::ReceiveRefused)
                .await;
            return ControlFlow::Continue(());
        }
        // RX can have been invalidated while an older assembly was still
        // retained (for example after a recovery request). Once this sync_id
        // is accepted, only its assembly may remain eligible for a later
        // timeout.
        self.topology.retain_assembly(sync_id);
        let count = usize::from(chunk_count);
        let index = usize::from(chunk_index);
        if count == 0 || count > MAX_TOPOLOGY_SNAPSHOT_CHUNKS || index >= count {
            self.refuse_snapshot(Some(sync_id), SnapshotRecoveryReason::MalformedChunk)
                .await;
            return ControlFlow::Continue(());
        }
        let (chunk_bytes, chunk_neighbors) = topology_sync_chunk_bytes(&advertisements);
        // `retain_assembly` above keeps at most the current transfer, so this
        // snapshot is the single in-flight RX assembly by construction.
        let assemblies = &self.topology.assemblies;
        let total_bytes = assemblies
            .values()
            .map(|assembly| assembly.bytes)
            .sum::<usize>()
            .saturating_add(chunk_bytes);
        let (entry_count, entry_lsa_count, entry_neighbors, duplicate) = assemblies
            .get(&sync_id)
            .map(|assembly| {
                (
                    assembly.chunks.len(),
                    assembly.lsa_count,
                    assembly.neighbors,
                    assembly
                        .chunks
                        .get(index)
                        .and_then(Option::as_ref)
                        .map(|existing| existing == &advertisements),
                )
            })
            .unwrap_or((count, 0, 0, None));
        if entry_count != count {
            self.refuse_snapshot(Some(sync_id), SnapshotRecoveryReason::InconsistentChunk)
                .await;
            return ControlFlow::Continue(());
        }
        if let Some(identical) = duplicate {
            // A duplicate identical chunk is harmless and must not consume
            // the bounded assembly budget a second time. A conflicting
            // duplicate indicates a malformed/replayed transfer and restarts
            // recovery for this snapshot.
            if !identical {
                self.refuse_snapshot(Some(sync_id), SnapshotRecoveryReason::InconsistentChunk)
                    .await;
            }
            return ControlFlow::Continue(());
        }
        if total_bytes > MAX_TOPOLOGY_SNAPSHOT_BYTES
            || entry_lsa_count.saturating_add(advertisements.len()) > MAX_TOPOLOGY_SNAPSHOT_LSAS
            || entry_neighbors.saturating_add(chunk_neighbors) > MAX_TOPOLOGY_SNAPSHOT_NEIGHBORS
        {
            self.refuse_snapshot(Some(sync_id), SnapshotRecoveryReason::AssemblyTooLarge)
                .await;
            return ControlFlow::Continue(());
        }
        let entry = self
            .topology
            .assemblies
            .entry(sync_id)
            .or_insert_with(|| SnapshotAssembly {
                chunks: vec![None; count],
                bytes: 0,
                lsa_count: 0,
                neighbors: 0,
                started: Instant::now(),
            });
        entry.bytes = entry.bytes.saturating_add(chunk_bytes);
        entry.lsa_count = entry.lsa_count.saturating_add(advertisements.len());
        entry.neighbors = entry.neighbors.saturating_add(chunk_neighbors);
        entry.chunks[index] = Some(advertisements);
        if entry.chunks.iter().any(Option::is_none) {
            return ControlFlow::Continue(());
        }
        let complete = self
            .topology
            .assemblies
            .remove(&sync_id)
            .expect("existing snapshot")
            .chunks
            .into_iter()
            .flatten()
            .flatten()
            .collect::<Vec<_>>();
        if !self.topology.state.begin_apply(sync_id) {
            self.refuse_snapshot(Some(sync_id), SnapshotRecoveryReason::ApplyRefused)
                .await;
            return ControlFlow::Continue(());
        }
        match dataplane::apply_topology_snapshot(
            self.link.as_ref(),
            complete,
            &self.runtime.topology,
        )
        .await
        {
            Ok(result) => self.snapshot_applied(sync_id, result).await,
            Err(_) => {
                self.refuse_snapshot(Some(sync_id), SnapshotRecoveryReason::SnapshotRejected)
                    .await;
                ControlFlow::Continue(())
            }
        }
    }

    async fn reacknowledge_snapshot(&mut self, sync_id: u64) {
        let link = &self.link;
        if send_topology_snapshot_ack(link, sync_id).await {
            let restored_rx = self.topology.state.restore_completed_snapshot(sync_id);
            if self.topology.state.can_apply_delta()
                && (self.sync.mark_snapshot_received() || restored_rx)
            {
                // The Link flag may already have been set by another
                // duplicate, but the local state machine still needs a wakeup
                // after recovery moved RX back to Synchronized.
                self.runtime.circuits.opens.request_reconcile();
            }
        } else {
            self.sync.mark_inbound_unsynchronized();
        }
    }

    async fn snapshot_applied(
        &mut self,
        sync_id: u64,
        result: TopologyApplyResult,
    ) -> ControlFlow<()> {
        let link = &self.link;
        self.topology.state.applied(sync_id);
        self.topology.record_completed(sync_id);
        let became_ready = self.sync.mark_snapshot_received();
        if !result.fanout.is_empty() {
            fanout_topology_delta(link.instance(), result.fanout, &self.runtime.links).await;
        }
        if became_ready || result.generation_changed {
            self.runtime.circuits.opens.request_reconcile();
        }
        if !send_topology_snapshot_ack(link, sync_id).await {
            self.sync.mark_inbound_unsynchronized();
            return ControlFlow::Continue(());
        }
        if !self.sync.is_ready() && self.topology.pending.is_none() {
            // RFC-0016: SnapshotRequired recovery is bidirectional. The
            // peer's fresh Snapshot just repaired our inbound; if our own
            // outbound is still unsynchronized (e.g. its Delta outbox
            // overflowed and was cleared), re-fix and send our Snapshot so
            // the peer can recover toward us too.
            if self.topology.recovery_budget_exhausted() {
                tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, "topology snapshot recovery budget exhausted by outbound resend");
                link.close("topology_sync_recovery_budget_exhausted");
                return ControlFlow::Break(());
            }
            self.topology.state.invalidate_tx();
            if let Some(sync_id) = self
                .send_snapshot(
                    "outbound topology snapshot resend after inbound recovery failed",
                    "topology snapshot resend after inbound recovery failed",
                )
                .await
            {
                tracing::debug!(peer_name = %self.link.peer, peer_identity = %self.link.peer_identity, sync_id, "outbound topology snapshot resent after inbound recovery");
            }
        }
        ControlFlow::Continue(())
    }

    pub(super) fn on_snapshot_ack(&mut self, sync_id: u64) {
        let link = &self.link;
        if self
            .topology
            .pending
            .as_ref()
            .is_some_and(|pending| pending.sync_id == sync_id)
            && self.topology.state.acknowledge(sync_id)
        {
            self.topology.pending = None;
            if self.sync.mark_snapshot_acknowledged() {
                self.runtime.circuits.opens.request_reconcile();
            }
            tracing::debug!(peer_name = %link.peer, peer_identity = %link.peer_identity, sync_id, "reliable topology snapshot acknowledged");
        } else {
            tracing::debug!(peer_name = %link.peer, peer_identity = %link.peer_identity, sync_id, "ignored stale reliable topology snapshot acknowledgement");
        }
    }

    pub(super) async fn on_snapshot_request(&mut self, reason: u16) -> ControlFlow<()> {
        let link = &self.link;
        tracing::debug!(peer_name = %link.peer, peer_identity = %link.peer_identity, reason, "reliable topology snapshot requested");
        // The peer requests our outbound Snapshot. Keep the already applied
        // inbound Snapshot usable; resetting both directions can leave the
        // two handlers waiting for each other's recovery Snapshot.
        self.sync.mark_outbound_unsynchronized();
        if self.topology.pending.is_some() {
            // A current Snapshot is already in flight. RFC-0016 requires
            // duplicate Requests to merge rather than replacing it and
            // resetting its ACK deadline. Keep Deltas queued after that
            // Snapshot was fixed; they describe changes not covered by the
            // in-flight Snapshot and must be flushed after its ACK.
            return ControlFlow::Continue(());
        }
        // No Snapshot is active, so the new Snapshot will be fixed from the
        // current topology. Only Deltas already represented by that Snapshot
        // may be discarded; changes queued while it is being generated or
        // sent remain in the outbox.
        self.sync.clear_deltas().await;
        self.topology.state.invalidate_tx();
        if self.topology.recovery_budget_exhausted() {
            tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, "topology snapshot recovery budget exhausted by request");
            link.close("topology_sync_recovery_budget_exhausted");
            return ControlFlow::Break(());
        }
        match self
            .send_snapshot(
                "requested reliable topology snapshot send failed",
                "topology snapshot recovery send failed",
            )
            .await
        {
            Some(_) => ControlFlow::Continue(()),
            None => ControlFlow::Break(()),
        }
    }
}
