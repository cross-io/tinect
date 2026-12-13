use super::*;

pub struct InboundDispatch {
    pub identity: Arc<SigningKey>,
    pub authorizations: CircuitAuthorizations,
    pub relay_labels: RelayLabelTables,
    pub sessions: SessionManager,
    pub cancellation: CancellationToken,
    pub circuit_opens: CircuitOpenManager,
    pub circuit_router: Arc<Router>,
    pub circuit_dns: CircuitDnsClient,
}

#[derive(Clone)]
pub(super) struct SecureReceiveContext {
    pub(super) identity: Arc<SigningKey>,
    pub(super) egress: EgressPolicy,
    pub(super) source_policy: SourceAddressPolicy,
    pub(super) metrics: Arc<Observability>,
    pub(super) authorizations: CircuitAuthorizations,
    pub(super) relay_labels: RelayLabelTables,
    pub(super) sessions: SessionManager,
    pub(super) circuit_router: Arc<Router>,
    pub(super) circuit_opens: CircuitOpenManager,
    pub(super) return_flows: crate::return_path::ReturnFlowTable,
    pub(super) circuit_dns: CircuitDnsClient,
    pub(super) supervisor: DaemonSupervisor,
}

pub(super) const CIRCUIT_BROKEN_FEEDBACK_ATTEMPTS: usize = 3;
pub(super) fn circuit_broken_feedback_ttl() -> std::time::Duration {
    crate::timing::active().no_session_feedback_ttl
}
pub(super) const MAX_CIRCUIT_BROKEN_FEEDBACKS: usize = 4096;

pub fn should_report_circuit_broken_feedback(
    seen: &mut HashMap<CircuitId, Instant>,
    circuit_id: CircuitId,
    now: Instant,
) -> bool {
    // Per-key TTL first, so an expired entry re-reports without waiting for a
    // full-table sweep. Full sweeps are lazy: scanning up to 4096 entries on
    // every unknown-session packet is O(N) per drop.
    if let Some(timestamp) = seen.get(&circuit_id)
        && now
            .checked_duration_since(*timestamp)
            .is_some_and(|age| age < circuit_broken_feedback_ttl())
    {
        return false;
    }
    if !seen.contains_key(&circuit_id) {
        if seen.len() >= MAX_CIRCUIT_BROKEN_FEEDBACKS {
            // Under pressure, reclaim expired entries once before refusing.
            seen.retain(|_, timestamp| {
                now.checked_duration_since(*timestamp)
                    .is_some_and(|age| age < circuit_broken_feedback_ttl())
            });
            if seen.len() >= MAX_CIRCUIT_BROKEN_FEEDBACKS {
                return false;
            }
        } else if seen.len() >= 1024 {
            seen.retain(|_, timestamp| {
                now.checked_duration_since(*timestamp)
                    .is_some_and(|age| age < circuit_broken_feedback_ttl())
            });
        }
    }
    seen.insert(circuit_id, now);
    true
}
