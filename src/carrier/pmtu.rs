//! Bare-carrier path MTU discovery state.

use super::{CarrierError, is_local_backpressure_errno, is_local_oversize_errno};
use std::time::{Duration, Instant};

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

/// A local EMSGSIZE is deterministic for the current socket path, unlike a
/// missing acknowledgement. Retrying the same candidate cannot provide new
/// information and only repeats framing, AEAD work and a failed send.
pub(super) fn pmtu_should_retry_candidate(reason: Option<PmtuFailureReason>) -> bool {
    !matches!(reason, Some(PmtuFailureReason::LocalOversize))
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
            state.upper_bound = state.upper_bound.max(bare_target_upper.saturating_sub(4));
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

    #[test]
    fn local_pmtu_oversize_is_not_retried() {
        assert!(!pmtu_should_retry_candidate(Some(
            PmtuFailureReason::LocalOversize,
        )));
        assert!(pmtu_should_retry_candidate(Some(
            PmtuFailureReason::AckTimeout,
        )));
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
    fn pmtu_helpers_cover_retry_and_reprobe_boundaries() {
        assert!(pmtu_should_retry_candidate(None));
        assert!(pmtu_should_retry_candidate(Some(
            PmtuFailureReason::AckTimeout
        )));
        assert!(!pmtu_should_retry_candidate(Some(
            PmtuFailureReason::LocalOversize
        )));
        let now = Instant::now();
        assert!(!pmtu_upward_reprobe_due(None, now));
        assert!(!pmtu_upward_reprobe_due(
            Some(now + Duration::from_secs(1)),
            now
        ));
        assert!(pmtu_upward_reprobe_due(Some(now), now));
    }
}
