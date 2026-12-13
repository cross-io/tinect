//! Path MTU discovery: RFC-0014 probing on bare carriers and Quinn's
//! DPLPMTUD limit on full QUIC carriers, both published as Link capacity.

use super::{
    CapacityChangeReason, CarrierError, Link, LinkCapacityChanged, LinkCarrier, LinkWorker,
    is_local_backpressure_errno, is_local_oversize_errno,
};
use crate::{
    mtu::{
        BARE_RECEIVE_ID_LEN, INITIAL_BARE_PHYSICAL_SIZE, user_ip_capacity_from_physical_with_fec,
    },
    physical::PhysicalPayload,
};
use parking_lot::Mutex;
use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, broadcast};
use tokio_util::sync::CancellationToken;

/// The bare wire length of a probe without padding: form, receive id,
/// sequence, probe id, target length and AEAD tag.
const MIN_PROBE_WIRE_LEN: u16 = 39;
const PROBE_ACK_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_ATTEMPTS: usize = 3;
const PROBE_IDLE_WAIT: Duration = Duration::from_secs(600);
/// Pause after re-checking the confirmed capacity.
const RECHECK_COOLDOWN: Duration = Duration::from_secs(5);
/// Pause between binary-search rounds.
const SEARCH_COOLDOWN: Duration = Duration::from_millis(50);
const QUIC_CAPACITY_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// RFC-0014 probing state of one bare Link, in Physical-frame units; the
/// receive-id header is only added on the wire.
pub(super) struct BarePmtu {
    /// Largest bare wire datagram a probe may target.
    pub(super) target_upper: u16,
    /// The confirmed capacity, mirrored out of `state` so the send path
    /// reads it without locking.
    pub(super) capacity: AtomicU64,
    /// Boxed: the search state is cold, and keeping it inline would make
    /// the bare variant dominate the size of every `LinkCarrier`.
    pub(super) state: Box<Mutex<PmtuState>>,
    acknowledged: Notify,
    started: AtomicBool,
}

impl BarePmtu {
    pub(super) fn new(target_upper: u16) -> Self {
        let state = PmtuState::new(target_upper);
        Self {
            target_upper,
            capacity: AtomicU64::new(u64::from(state.confirmed_capacity)),
            state: Box::new(Mutex::new(state)),
            acknowledged: Notify::new(),
            started: AtomicBool::new(false),
        }
    }

    /// Check that a probe of `wire_len` bare bytes really targets
    /// `target_len`, within this Link's bounds.
    pub(super) fn check_probe(&self, target_len: u16, wire_len: usize) -> Result<(), CarrierError> {
        if target_len < MIN_PROBE_WIRE_LEN || target_len > self.target_upper {
            return Err(CarrierError::Protocol(
                "PMTU probe target is outside the link bounds".into(),
            ));
        }
        if wire_len != usize::from(target_len) {
            return Err(CarrierError::Protocol(
                "PMTU probe length does not match target".into(),
            ));
        }
        Ok(())
    }

    /// Accept a ProbeAck for the probe in flight, if it matches.
    pub(super) fn acknowledge(&self, probe_id: u64, target_len: u16) {
        if self
            .state
            .lock()
            .acknowledge(probe_id, target_len, Instant::now())
        {
            self.acknowledged.notify_one();
        }
    }
}

/// Quinn's DPLPMTUD limit as last observed by the Link.
pub(super) struct QuicCapacity {
    observed: AtomicU64,
    generation: AtomicU64,
    monitor_started: AtomicBool,
}

impl Default for QuicCapacity {
    fn default() -> Self {
        Self {
            observed: AtomicU64::new(0),
            generation: AtomicU64::new(1),
            monitor_started: AtomicBool::new(false),
        }
    }
}

impl QuicCapacity {
    /// Record the current limit. Returns its generation and whether it
    /// changed from an earlier observation.
    fn observe(&self, capacity: u16) -> (u64, bool) {
        let previous = self.observed.swap(u64::from(capacity), Ordering::AcqRel);
        let changed = previous != 0 && previous != u64::from(capacity);
        let generation = if changed {
            self.generation
                .fetch_add(1, Ordering::AcqRel)
                .saturating_add(1)
        } else {
            self.generation.load(Ordering::Acquire)
        };
        (generation, changed)
    }
}

/// A new confirmed Physical-frame capacity to publish.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct CapacityChange {
    pub(super) capacity: u16,
    pub(super) generation: u64,
    pub(super) reason: CapacityChangeReason,
}

/// What the probe loop does after one attempt.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AttemptNext {
    /// Probe the same target again.
    Retry,
    /// The target is settled for this round.
    Done,
    /// The carrier is gone; stop probing.
    Teardown,
}

impl Link {
    pub fn subscribe_capacity_changed(&self) -> broadcast::Receiver<LinkCapacityChanged> {
        self.capacity_events.subscribe()
    }

    fn publish_capacity_changed(&self, change: CapacityChange) {
        let _ = self.capacity_events.send(LinkCapacityChanged {
            link_instance: self.instance,
            user_ip_capacity: self.user_ip_capacity(change.capacity),
            capacity_generation: change.generation,
            reason: change.reason,
        });
    }

    fn user_ip_capacity(&self, physical_capacity: u16) -> u16 {
        u16::try_from(user_ip_capacity_from_physical_with_fec(
            usize::from(physical_capacity),
            self.fec.enabled,
        ))
        .expect("user IP capacity fits in u16")
    }

    /// Returns the locally confirmed user IP capacity and semantic version.
    /// Full QUIC carriers delegate path discovery to Quinn and treat its
    /// application DATAGRAM limit as the Physical-frame capacity. Bare
    /// carriers publish the confirmed Physical-frame probe after removing the
    /// receive-id header. Both paths normalize to complete user IP bytes here.
    pub fn confirmed_user_ip_capacity(&self) -> Option<(u16, u64)> {
        let (physical_capacity, generation) = match &self.carrier {
            LinkCarrier::Quic { capacity } => {
                let physical_capacity = self
                    .max_datagram_size()
                    .and_then(|capacity| u16::try_from(capacity).ok())?;
                let (generation, changed) = capacity.observe(physical_capacity);
                if changed {
                    self.publish_capacity_changed(CapacityChange {
                        capacity: physical_capacity,
                        generation,
                        reason: CapacityChangeReason::QuicDplpmtud,
                    });
                }
                (physical_capacity, generation)
            }
            LinkCarrier::BareUdp { pmtu, .. } => {
                let state = pmtu.state.lock();
                (state.confirmed_capacity, state.capacity_generation)
            }
        };
        Some((self.user_ip_capacity(physical_capacity), generation))
    }

    /// Quinn exposes DPLPMTUD changes through a polled DATAGRAM limit.  Keep
    /// the local capacity event path independent from topology/route refresh
    /// cadence by polling that limit with a weak Link reference.
    pub fn take_capacity_monitor(self: &Arc<Self>) -> Option<LinkWorker> {
        let LinkCarrier::Quic { capacity } = &self.carrier else {
            return None;
        };
        if capacity.monitor_started.swap(true, Ordering::AcqRel) {
            return None;
        }
        let weak = Arc::downgrade(self);
        let cancellation = self.worker_cancel.clone();
        Some(Box::pin(async move {
            loop {
                let Some(link) = weak.upgrade() else { return };
                let _ = link.confirmed_user_ip_capacity();
                drop(link);
                tokio::select! {
                    _ = cancellation.cancelled() => return,
                    _ = tokio::time::sleep(QUIC_CAPACITY_POLL_INTERVAL) => {}
                }
            }
        }))
    }

    /// Start the RFC-0014 authenticated binary-search probe loop.
    pub fn take_bare_pmtu_worker(self: &Arc<Self>) -> Option<LinkWorker> {
        let LinkCarrier::BareUdp { pmtu, .. } = &self.carrier else {
            return None;
        };
        if pmtu.started.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(Box::pin(run_bare_pmtu(
            Arc::downgrade(self),
            self.worker_cancel.clone(),
        )))
    }

    /// Send one probe for `target` and wait for its acknowledgement. `None`
    /// means the worker must stop.
    async fn probe(
        &self,
        pmtu: &BarePmtu,
        target: u16,
        cancellation: &CancellationToken,
    ) -> Option<Result<(), PmtuFailureReason>> {
        let mut id = [0; 8];
        getrandom::fill(&mut id).expect("OS random source unavailable");
        let probe_id = u64::from_be_bytes(id);
        let attempt_id = pmtu
            .state
            .lock()
            .begin_attempt(probe_id, target, Instant::now());
        let target_len = target.saturating_add(BARE_RECEIVE_ID_LEN as u16);
        let sent = self.send_physical(PhysicalPayload::Probe {
            probe_id,
            target_len,
            padding: vec![0; usize::from(target_len.saturating_sub(MIN_PROBE_WIRE_LEN))],
        });
        if sent.is_ok() {
            tokio::select! {
                _ = cancellation.cancelled() => return None,
                _ = self.connection.closed() => return None,
                _ = pmtu.acknowledged.notified() => {}
                _ = tokio::time::sleep(PROBE_ACK_TIMEOUT) => {}
            }
        }
        let acknowledged = pmtu.state.lock().end_attempt(attempt_id);
        let outcome = match sent {
            Err(error) => Err(classify_pmtu_failure(&error)),
            Ok(()) if acknowledged => Ok(()),
            Ok(()) => Err(PmtuFailureReason::AckTimeout),
        };
        if let Err(reason) = outcome {
            self.counters.record_pmtu_failure(reason);
        }
        Some(outcome)
    }
}

async fn run_bare_pmtu(link: Weak<Link>, cancellation: CancellationToken) {
    loop {
        let Some(link) = link.upgrade() else { return };
        let LinkCarrier::BareUdp { pmtu, .. } = &link.carrier else {
            return;
        };
        let next_target = pmtu.state.lock().next_target();
        let Some(target) = next_target else {
            tokio::select! {
                _ = cancellation.cancelled() => return,
                _ = link.connection.closed() => return,
                _ = tokio::time::sleep(PROBE_IDLE_WAIT) => {}
            }
            continue;
        };
        let mut succeeded = false;
        for _ in 0..PROBE_ATTEMPTS {
            let Some(outcome) = link.probe(pmtu, target, &cancellation).await else {
                return;
            };
            succeeded = outcome.is_ok();
            let next = {
                let mut state = pmtu.state.lock();
                let (next, change) =
                    state.record_attempt(target, outcome, pmtu.target_upper, Instant::now());
                if let Some(change) = change {
                    pmtu.capacity
                        .store(u64::from(change.capacity), Ordering::Release);
                    link.publish_capacity_changed(change);
                }
                next
            };
            match next {
                AttemptNext::Retry => {}
                AttemptNext::Done => break,
                // Do not keep the Link alive while a closed carrier is being
                // retried: returning drops this temporary strong reference.
                AttemptNext::Teardown => return,
            }
        }
        let cooldown = pmtu.state.lock().finish_round(target, succeeded);
        tokio::select! {
            _ = cancellation.cancelled() => return,
            _ = link.connection.closed() => return,
            _ = tokio::time::sleep(cooldown) => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PmtuFailureReason {
    LocalOversize,
    QueuePressure,
    AckTimeout,
    PeerTeardown,
    Protocol,
}

pub(super) fn classify_pmtu_failure(error: &CarrierError) -> PmtuFailureReason {
    match error {
        CarrierError::DatagramTooLarge { .. } => PmtuFailureReason::LocalOversize,
        CarrierError::AdmissionRejected => PmtuFailureReason::QueuePressure,
        CarrierError::LocalIo(errno) if is_local_backpressure_errno(*errno) => {
            PmtuFailureReason::QueuePressure
        }
        CarrierError::LocalIo(errno) if is_local_oversize_errno(*errno) => {
            PmtuFailureReason::LocalOversize
        }
        CarrierError::EndpointClosed
        | CarrierError::Quinn(_)
        | CarrierError::Connect(_)
        | CarrierError::Write(_)
        | CarrierError::Read(_) => PmtuFailureReason::PeerTeardown,
        _ => PmtuFailureReason::Protocol,
    }
}

// A recovered first hop must raise its active send budget promptly enough for
// the dynamic-budget contract, while a stable known ceiling must not restart
// the local binary search every few seconds.
pub(super) fn bare_pmtu_upward_reprobe_interval() -> Duration {
    crate::timing::active().bare_pmtu_upward_reprobe_interval
}

pub(super) fn pmtu_upward_reprobe_due(next: Option<Instant>, now: Instant) -> bool {
    next.is_some_and(|due| now >= due)
}

pub(super) struct ProbeInFlight {
    pub(super) attempt_id: u64,
    pub(super) probe_id: u64,
    pub(super) target: u16,
    pub(super) deadline: Instant,
    pub(super) acknowledged: bool,
}

pub(super) struct PmtuState {
    pub(super) confirmed_capacity: u16,
    pub(super) safe_capacity: u16,
    pub(super) lower_bound: u16,
    pub(super) upper_bound: u16,
    pub(super) active: Option<ProbeInFlight>,
    pub(super) consecutive_successes: u8,
    pub(super) consecutive_failures: u8,
    pub(super) last_confirmed_at: Option<Instant>,
    /// After a failed upward probe, retain the learned ceiling until a
    /// deliberately infrequent recovery check. This avoids restarting the
    /// same local binary search after every successful downward check.
    pub(super) next_upward_reprobe_at: Option<Instant>,
    pub(super) capacity_generation: u64,
    pub(super) next_attempt_id: u64,
}

impl PmtuState {
    fn new(target_upper: u16) -> Self {
        let initial = INITIAL_BARE_PHYSICAL_SIZE as u16;
        Self {
            confirmed_capacity: initial,
            safe_capacity: initial,
            lower_bound: initial,
            upper_bound: target_upper.saturating_sub(BARE_RECEIVE_ID_LEN as u16),
            active: None,
            consecutive_successes: 0,
            consecutive_failures: 0,
            last_confirmed_at: None,
            next_upward_reprobe_at: None,
            capacity_generation: 1,
            next_attempt_id: 0,
        }
    }

    /// The next candidate: the binary-search midpoint while the search window
    /// is open, otherwise a re-check of the confirmed capacity.
    fn next_target(&self) -> Option<u16> {
        let target = if self.confirmed_capacity < self.upper_bound {
            // A downward failure keeps the historical lower bound for future
            // recovery, but that bound may now be below the confirmed
            // capacity. Never probe below confirmed: the binary search would
            // repeat a smaller, already-known value forever.
            let lower_bound = self.lower_bound.max(self.confirmed_capacity);
            lower_bound.saturating_add(
                self.upper_bound
                    .saturating_sub(lower_bound)
                    .saturating_add(1)
                    / 2,
            )
        } else if self.confirmed_capacity >= self.safe_capacity {
            // Downward checks have a short cadence, separate from the long
            // upward hysteresis, so a carrier failure tightens the software
            // budget promptly. Once the path recovers, a successful check
            // reopens the upward search window.
            self.confirmed_capacity
        } else {
            0
        };
        (target > 0).then_some(target)
    }

    fn begin_attempt(&mut self, probe_id: u64, target: u16, now: Instant) -> u64 {
        self.next_attempt_id = self.next_attempt_id.saturating_add(1).max(1);
        self.active = Some(ProbeInFlight {
            attempt_id: self.next_attempt_id,
            probe_id,
            target,
            deadline: now + PROBE_ACK_TIMEOUT,
            acknowledged: false,
        });
        self.next_attempt_id
    }

    fn acknowledge(&mut self, probe_id: u64, target_len: u16, now: Instant) -> bool {
        match &mut self.active {
            Some(active)
                if active.probe_id == probe_id
                    && active.target.saturating_add(BARE_RECEIVE_ID_LEN as u16) == target_len
                    && now <= active.deadline =>
            {
                active.acknowledged = true;
                true
            }
            _ => false,
        }
    }

    /// Retire `attempt_id` and report whether its probe was acknowledged.
    fn end_attempt(&mut self, attempt_id: u64) -> bool {
        match &self.active {
            Some(active) if active.attempt_id == attempt_id => {
                let acknowledged = active.acknowledged;
                self.active = None;
                acknowledged
            }
            _ => false,
        }
    }

    /// Apply one attempt's outcome to the search state.
    fn record_attempt(
        &mut self,
        target: u16,
        outcome: Result<(), PmtuFailureReason>,
        target_upper: u16,
        now: Instant,
    ) -> (AttemptNext, Option<CapacityChange>) {
        let change = |reason| {
            move |(capacity, generation)| CapacityChange {
                capacity,
                generation,
                reason,
            }
        };
        match outcome {
            Ok(()) => (
                AttemptNext::Done,
                apply_pmtu_success(self, target, target_upper, now)
                    .map(change(CapacityChangeReason::ProbeConfirmed)),
            ),
            // A local EMSGSIZE is deterministic for the current socket path,
            // unlike a missing acknowledgement: retrying the same candidate
            // cannot provide new information.
            Err(PmtuFailureReason::LocalOversize) => (
                AttemptNext::Done,
                tighten_pmtu_after_failure(self, target, now)
                    .map(change(CapacityChangeReason::ProbeDecreased)),
            ),
            Err(PmtuFailureReason::AckTimeout) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.consecutive_successes = 0;
                (
                    AttemptNext::Retry,
                    tighten_pmtu_after_failure(self, target, now)
                        .map(change(CapacityChangeReason::ProbeDecreased)),
                )
            }
            Err(
                reason @ (PmtuFailureReason::QueuePressure
                | PmtuFailureReason::PeerTeardown
                | PmtuFailureReason::Protocol),
            ) => {
                // Local pressure and protocol errors say nothing about the
                // path, so they neither confirm nor tighten it.
                self.consecutive_successes = 0;
                self.consecutive_failures = 0;
                let next = if reason == PmtuFailureReason::PeerTeardown {
                    AttemptNext::Teardown
                } else {
                    AttemptNext::Retry
                };
                (next, None)
            }
        }
    }

    /// Close a probe round and return the pause before the next one.
    fn finish_round(&mut self, target: u16, succeeded: bool) -> Duration {
        if !succeeded {
            self.upper_bound = self.upper_bound.max(self.confirmed_capacity);
        }
        if target == self.confirmed_capacity {
            RECHECK_COOLDOWN
        } else {
            SEARCH_COOLDOWN
        }
    }
}

/// Tighten the software PMTU after a probe that did not establish a usable
/// candidate. The returned generation is published by the Link layer only
/// when the confirmed capacity actually changed.
pub(super) fn tighten_pmtu_after_failure(
    state: &mut PmtuState,
    target: u16,
    now: Instant,
) -> Option<(u16, u64)> {
    if target == state.confirmed_capacity {
        let previous = state.confirmed_capacity;
        state.confirmed_capacity = previous.saturating_sub(64).max(state.safe_capacity);
        state.lower_bound = state.safe_capacity;
        state.upper_bound = previous.saturating_sub(1).max(state.confirmed_capacity);
        state.last_confirmed_at = Some(now);
        state.next_upward_reprobe_at = Some(now + bare_pmtu_upward_reprobe_interval());
        state.capacity_generation = state.capacity_generation.saturating_add(1);
        Some((state.confirmed_capacity, state.capacity_generation))
    } else {
        state.upper_bound = target.saturating_sub(1).max(state.confirmed_capacity);
        state.next_upward_reprobe_at = Some(now + bare_pmtu_upward_reprobe_interval());
        None
    }
}

/// Apply a successful probe to the hysteresis state. A return value denotes a
/// newly confirmed capacity that the Link layer must publish.
pub(super) fn apply_pmtu_success(
    state: &mut PmtuState,
    target: u16,
    bare_target_upper: u16,
    now: Instant,
) -> Option<(u16, u64)> {
    state.consecutive_successes = state.consecutive_successes.saturating_add(1);
    state.consecutive_failures = 0;
    if state.consecutive_successes >= 2 && target > state.confirmed_capacity {
        state.confirmed_capacity = target;
        state.lower_bound = target;
        state.consecutive_successes = 0;
        state.last_confirmed_at = Some(now);
        state.capacity_generation = state.capacity_generation.saturating_add(1);
        Some((target, state.capacity_generation))
    } else if target == state.confirmed_capacity {
        state.consecutive_successes = 0;
        state.last_confirmed_at = Some(now);
        // A successful re-check proves that the current path remains usable.
        // A prior local EMSGSIZE has already taught us a tighter ceiling, so
        // only re-open that upward search on its recovery cadence instead of
        // repeating known failures on every downward check.
        if pmtu_upward_reprobe_due(state.next_upward_reprobe_at, now) {
            state.lower_bound = state.confirmed_capacity;
            state.upper_bound = state
                .upper_bound
                .max(bare_target_upper.saturating_sub(BARE_RECEIVE_ID_LEN as u16));
            state.next_upward_reprobe_at = None;
        }
        None
    } else {
        None
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::tests::{bare_pmtu, bare_quic_link_pair, full_quic_link_pair, join_task};

    #[test]
    fn local_pmtu_oversize_is_not_retried() {
        let now = Instant::now();
        let mut state = pmtu_state_for_test();
        assert_eq!(
            state.record_attempt(1_300, Err(PmtuFailureReason::LocalOversize), 1_448, now),
            (AttemptNext::Done, None)
        );
        assert_eq!(state.upper_bound, 1_299);
        assert_eq!(
            state
                .record_attempt(1_200, Err(PmtuFailureReason::AckTimeout), 1_448, now)
                .0,
            AttemptNext::Retry
        );
    }

    #[test]
    fn pmtu_attempt_outcomes_drive_the_search_state() {
        let now = Instant::now();
        let mut state = pmtu_state_for_test();
        assert_eq!(
            state.record_attempt(1_200, Err(PmtuFailureReason::AckTimeout), 1_448, now),
            (
                AttemptNext::Retry,
                Some(CapacityChange {
                    capacity: 1_136,
                    generation: 2,
                    reason: CapacityChangeReason::ProbeDecreased,
                })
            )
        );
        assert_eq!(state.consecutive_failures, 1);

        let mut state = pmtu_state_for_test();
        state.consecutive_successes = 1;
        assert_eq!(
            state.record_attempt(1_300, Ok(()), 1_448, now),
            (
                AttemptNext::Done,
                Some(CapacityChange {
                    capacity: 1_300,
                    generation: 2,
                    reason: CapacityChangeReason::ProbeConfirmed,
                })
            )
        );

        for (reason, next) in [
            (PmtuFailureReason::QueuePressure, AttemptNext::Retry),
            (PmtuFailureReason::Protocol, AttemptNext::Retry),
            (PmtuFailureReason::PeerTeardown, AttemptNext::Teardown),
        ] {
            let mut state = pmtu_state_for_test();
            state.consecutive_successes = 1;
            state.consecutive_failures = 1;
            assert_eq!(
                state.record_attempt(1_300, Err(reason), 1_448, now),
                (next, None)
            );
            assert_eq!(
                (state.consecutive_successes, state.consecutive_failures),
                (0, 0)
            );
            assert_eq!(state.upper_bound, 1_400);
        }
    }

    #[test]
    fn pmtu_targets_search_upward_then_recheck_the_confirmed_capacity() {
        let state = PmtuState::new(1_472);
        assert_eq!(state.upper_bound, 1_468);
        assert_eq!(state.next_target(), Some(1_332));
        // A stale lower bound below confirmed never pulls the search down.
        let mut state = pmtu_state_for_test();
        state.lower_bound = 1_000;
        assert_eq!(state.next_target(), Some(1_300));
        state.upper_bound = 1_200;
        assert_eq!(state.next_target(), Some(1_200));
        assert_eq!(state.finish_round(1_200, false), RECHECK_COOLDOWN);
        assert_eq!(state.finish_round(1_300, true), SEARCH_COOLDOWN);
        state.upper_bound = 0;
        state.finish_round(1_300, false);
        assert_eq!(state.upper_bound, 1_200);
        state.upper_bound = 0;
        state.confirmed_capacity = 0;
        assert_eq!(state.next_target(), None);
    }

    #[test]
    fn pmtu_acknowledgements_match_only_the_attempt_in_flight() {
        let now = Instant::now();
        let mut state = pmtu_state_for_test();
        let attempt = state.begin_attempt(7, 1_300, now);
        assert!(!state.acknowledge(8, 1_304, now));
        assert!(!state.acknowledge(7, 1_300, now));
        assert!(!state.acknowledge(7, 1_304, now + PROBE_ACK_TIMEOUT + Duration::from_secs(1)));
        assert!(!state.end_attempt(attempt + 1));
        assert!(state.acknowledge(7, 1_304, now));
        assert!(state.end_attempt(attempt));
        assert!(state.active.is_none());
        assert!(!state.end_attempt(attempt));
        assert!(state.begin_attempt(7, 1_300, now) > attempt);
    }

    #[test]
    fn pmtu_failure_classification_preserves_local_and_peer_causes() {
        assert_eq!(
            classify_pmtu_failure(&CarrierError::DatagramTooLarge { size: 2, limit: 1 }),
            PmtuFailureReason::LocalOversize
        );
        assert_eq!(
            classify_pmtu_failure(&CarrierError::AdmissionRejected),
            PmtuFailureReason::QueuePressure
        );
        assert_eq!(
            classify_pmtu_failure(&CarrierError::LocalIo(libc::EAGAIN)),
            PmtuFailureReason::QueuePressure
        );
        assert_eq!(
            classify_pmtu_failure(&CarrierError::LocalIo(libc::EMSGSIZE)),
            PmtuFailureReason::LocalOversize
        );
        assert_eq!(
            classify_pmtu_failure(&CarrierError::EndpointClosed),
            PmtuFailureReason::PeerTeardown
        );
        assert_eq!(
            classify_pmtu_failure(&CarrierError::Protocol("invalid probe".into())),
            PmtuFailureReason::Protocol
        );
    }

    #[test]
    fn upward_pmtu_reprobe_waits_for_its_recovery_deadline() {
        let now = Instant::now();
        let due = now + bare_pmtu_upward_reprobe_interval();
        assert!(!pmtu_upward_reprobe_due(Some(due), now));
        assert!(pmtu_upward_reprobe_due(Some(due), due));
        assert!(!pmtu_upward_reprobe_due(None, due));
    }

    fn pmtu_state_for_test() -> PmtuState {
        PmtuState {
            confirmed_capacity: 1_200,
            safe_capacity: 1_000,
            lower_bound: 1_200,
            upper_bound: 1_400,
            active: None,
            consecutive_successes: 0,
            consecutive_failures: 0,
            last_confirmed_at: None,
            next_upward_reprobe_at: None,
            capacity_generation: 1,
            next_attempt_id: 0,
        }
    }

    #[test]
    fn pmtu_state_transitions_cover_tightening_confirmation_and_reprobe() {
        let now = Instant::now();
        let mut state = pmtu_state_for_test();
        assert_eq!(
            tighten_pmtu_after_failure(&mut state, 1_200, now),
            Some((1_136, 2))
        );
        assert_eq!(state.lower_bound, 1_000);
        assert_eq!(state.upper_bound, 1_199);
        assert!(state.next_upward_reprobe_at.is_some());

        let mut state = pmtu_state_for_test();
        assert_eq!(tighten_pmtu_after_failure(&mut state, 1_300, now), None);
        assert_eq!(state.confirmed_capacity, 1_200);
        assert_eq!(state.upper_bound, 1_299);
        assert!(state.next_upward_reprobe_at.is_some());

        let mut state = pmtu_state_for_test();
        assert_eq!(apply_pmtu_success(&mut state, 1_300, 1_448, now), None);
        assert_eq!(state.consecutive_successes, 1);
        assert_eq!(
            apply_pmtu_success(&mut state, 1_300, 1_448, now),
            Some((1_300, 2))
        );
        assert_eq!(state.lower_bound, 1_300);

        let mut state = pmtu_state_for_test();
        state.upper_bound = 1_250;
        state.next_upward_reprobe_at = Some(now - Duration::from_secs(1));
        assert_eq!(apply_pmtu_success(&mut state, 1_200, 1_448, now), None);
        assert_eq!(state.upper_bound, 1_444);
        assert!(state.next_upward_reprobe_at.is_none());

        let mut state = pmtu_state_for_test();
        assert_eq!(apply_pmtu_success(&mut state, 1_100, 1_448, now), None);
        assert_eq!(state.consecutive_successes, 1);
    }

    #[test]
    fn pmtu_helpers_cover_reprobe_boundaries() {
        let now = Instant::now();
        assert!(!pmtu_upward_reprobe_due(None, now));
        assert!(!pmtu_upward_reprobe_due(
            Some(now + Duration::from_secs(1)),
            now
        ));
        assert!(pmtu_upward_reprobe_due(Some(now), now));
    }

    #[tokio::test]
    async fn bare_pmtu_worker_tightens_capacity_after_unanswered_probes() {
        let (link, accepted, ..) = bare_quic_link_pair(0).await;
        // Nobody runs the server physical receiver, so probes go unanswered.
        // Pin the probe target at the confirmed capacity so the timeout
        // tightens the confirmed budget and publishes a decrease.
        {
            let mut state = bare_pmtu(&link).state.lock();
            state.upper_bound = state.confirmed_capacity;
        }
        let mut capacity_events = link.subscribe_capacity_changed();
        tokio::time::pause();
        let worker = tokio::spawn(link.take_bare_pmtu_worker().unwrap());
        for _ in 0..20 {
            if link.metrics().pmtu_ack_timeouts >= 1 {
                break;
            }
            tokio::time::advance(Duration::from_millis(200)).await;
            tokio::task::yield_now().await;
        }
        assert!(link.metrics().pmtu_ack_timeouts >= 1);
        let event = capacity_events
            .try_recv()
            .expect("an unanswered probe at the confirmed capacity publishes a decrease");
        assert_eq!(event.reason, CapacityChangeReason::ProbeDecreased);
        assert_eq!(event.capacity_generation, 2);
        link.worker_cancel.cancel();
        tokio::time::resume();
        join_task(worker, "bare PMTU worker").await.unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn bare_pmtu_worker_confirms_capacity_after_acknowledged_probes() {
        let (link, accepted, ..) = bare_quic_link_pair(0).await;
        let server_receiver = {
            let accepted = accepted.clone();
            tokio::spawn(async move { while accepted.recv_physical().await.is_ok() {} })
        };
        let client_receiver = {
            let link = link.clone();
            tokio::spawn(async move { while link.recv_physical().await.is_ok() {} })
        };
        let (_, initial_generation) = link.confirmed_user_ip_capacity().unwrap();
        let worker = tokio::spawn(link.take_bare_pmtu_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(400)).await;
        let (_, generation) = link.confirmed_user_ip_capacity().unwrap();
        assert!(
            generation > initial_generation,
            "acknowledged probes raise the confirmed capacity"
        );
        link.worker_cancel.cancel();
        join_task(worker, "bare PMTU worker").await.unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
        server_receiver.abort();
        client_receiver.abort();
        let _ = server_receiver.await;
        let _ = client_receiver.await;
    }

    #[tokio::test]
    async fn bare_pmtu_worker_idles_when_confirmed_capacity_is_below_the_safe_floor() {
        let (link, accepted, ..) = bare_quic_link_pair(0).await;
        // confirmed >= upper_bound selects the downward-check branch, but
        // confirmed < safe_capacity leaves no useful target: the worker must
        // idle instead of probing below the safe floor.
        {
            let mut state = bare_pmtu(&link).state.lock();
            state.confirmed_capacity = 1_468;
            state.upper_bound = 1_468;
            state.safe_capacity = 1_472;
        }
        let sent_before = link.metrics().tx_datagrams;
        let worker = tokio::spawn(link.take_bare_pmtu_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(link.metrics().tx_datagrams, sent_before);
        assert!(!worker.is_finished());
        link.worker_cancel.cancel();
        join_task(worker, "bare PMTU worker").await.unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn bare_pmtu_worker_retries_protocol_failures_without_stopping() {
        let (link, accepted, ..) = bare_quic_link_pair(0).await;
        // An upper bound beyond the link's probe ceiling makes every probe
        // fail its bounds check: a local protocol failure that must be
        // retried, never mistaken for a peer teardown.
        bare_pmtu(&link).state.lock().upper_bound = 2_000;
        let worker = tokio::spawn(link.take_bare_pmtu_worker().unwrap());
        tokio::time::sleep(Duration::from_millis(250)).await;
        let metrics = link.metrics();
        assert!(metrics.pmtu_protocol_errors >= 3);
        assert_eq!(metrics.pmtu_peer_teardowns, 0);
        assert!(!worker.is_finished());
        link.worker_cancel.cancel();
        join_task(worker, "bare PMTU worker").await.unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn quic_capacity_changes_publish_events_and_the_monitor_observes_the_limit() {
        let (link, accepted) = full_quic_link_pair(0).await;
        let mut events = link.subscribe_capacity_changed();
        let (capacity, generation) = link.confirmed_user_ip_capacity().unwrap();
        assert_eq!(generation, 1);
        // Simulate Quinn's DPLPMTUD reporting a different DATAGRAM limit: the
        // previously observed value no longer matches the current limit.
        let LinkCarrier::Quic { capacity: quic } = &link.carrier else {
            unreachable!("a full QUIC pair")
        };
        quic.observed.store(1, Ordering::Relaxed);
        let (same_capacity, bumped) = link.confirmed_user_ip_capacity().unwrap();
        assert_eq!(same_capacity, capacity);
        assert_eq!(bumped, 2);
        let event = events
            .try_recv()
            .expect("a capacity change is published to subscribers");
        assert_eq!(event.link_instance, link.instance());
        assert_eq!(event.user_ip_capacity, capacity);
        assert_eq!(event.capacity_generation, 2);
        assert_eq!(event.reason, CapacityChangeReason::QuicDplpmtud);

        let monitor = tokio::spawn(link.take_capacity_monitor().unwrap());
        tokio::time::sleep(Duration::from_millis(250)).await;
        // The monitor keeps polling the stable limit without republishing.
        assert!(!monitor.is_finished());
        assert!(events.try_recv().is_err());
        link.worker_cancel.cancel();
        join_task(monitor, "capacity monitor").await.unwrap();
        link.close("test shutdown");
        accepted.close("test shutdown");
    }
}
