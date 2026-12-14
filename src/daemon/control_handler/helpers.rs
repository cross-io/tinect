//! Control-plane message helpers shared by the worker and by Circuit
//! reconciliation: admission, send and lookup helpers.

use super::*;
use crate::{control::CircuitBrokenReason, daemon::runtime::LinkRegistry};
use std::time::Duration;

pub(crate) async fn notify_broken(
    links: &LinkRegistry,
    identity: &ed25519_dalek::SigningKey,
    broken: Vec<crate::circuit::BindingKey>,
) {
    for crate::circuit::BindingKey {
        incoming,
        circuit: circuit_id,
    } in broken
    {
        // Do not keep the registry read lock while waiting for QUIC stream
        // admission.  A saturated control stream must not block link
        // replacement/cleanup, and a single failed notification must not
        // strand the remaining circuits behind it.
        let Some(link) = links.by_instance(incoming) else {
            continue;
        };
        let message = ControlMessage::circuit_broken(
            identity,
            circuit_id,
            CircuitBrokenReason::LinkClosed.into(),
        );
        if let Err(error) =
            send_control_retrying(link.as_ref(), &message, &BROKEN_NOTICE_RETRY).await
        {
            tracing::debug!(
                peer_name = %link.peer,
                peer_identity = %link.peer_identity,
                ?circuit_id,
                error = %error,
                "circuit-broken notification could not be delivered"
            );
        }
    }
}

pub(crate) fn is_local_control_admission(error: &carrier::CarrierError) -> bool {
    matches!(
        error,
        carrier::CarrierError::AdmissionRejected | carrier::CarrierError::ControlStreamTimeout
    )
}

pub(crate) fn is_local_control_admission_rejection(retryable: bool, reason_code: u16) -> bool {
    retryable
        && OpenRejectReason::try_from(reason_code) == Ok(OpenRejectReason::LocalControlAdmission)
}

/// The rejection a relay sends when it could not deliver a lifecycle message.
pub(crate) fn forward_failure_reason(error: &carrier::CarrierError) -> OpenRejectReason {
    if is_local_control_admission(error) {
        OpenRejectReason::LocalControlAdmission
    } else {
        OpenRejectReason::MissingNextHop
    }
}

pub(crate) async fn send_open_reject(
    link: &dyn LinkHandle,
    identity: &ed25519_dalek::SigningKey,
    circuit_id: crate::circuit::CircuitId,
    retryable: bool,
    reason: OpenRejectReason,
) {
    let message = ControlMessage::open_reject(identity, circuit_id, retryable, reason.into());
    if let Err(error) = send_control_retrying(link, &message, &ADMISSION_RETRY).await {
        tracing::debug!(
            peer_name = %link.peer_name(),
            ?circuit_id,
            error = %error,
            "retryable circuit OPEN rejection could not be delivered"
        );
    }
}

pub(crate) async fn send_retryable_open_reject(
    link: &dyn LinkHandle,
    identity: &ed25519_dalek::SigningKey,
    circuit_id: crate::circuit::CircuitId,
) {
    send_open_reject(
        link,
        identity,
        circuit_id,
        true,
        OpenRejectReason::MissingNextHop,
    )
    .await;
}

pub(crate) const CONTROL_ADMISSION_RETRY_ATTEMPTS: u8 = 3;

/// A bounded retry schedule for one control message.
pub(crate) struct ControlRetry {
    pub(crate) attempts: u8,
    /// Bounds each attempt below the carrier's own control-stream timeout.
    pub(crate) attempt_timeout: Option<Duration>,
    /// The pause after the zero-based failed `attempt`.
    pub(crate) backoff: fn(u8) -> Duration,
    pub(crate) retryable: fn(&carrier::CarrierError) -> bool,
}

/// Retry local control-stream admission failures.
pub(crate) const ADMISSION_RETRY: ControlRetry = ControlRetry {
    attempts: CONTROL_ADMISSION_RETRY_ATTEMPTS,
    attempt_timeout: None,
    backoff: admission_backoff,
    retryable: is_local_control_admission,
};

/// Notify a previous hop that its circuit broke without stalling Link
/// teardown behind a saturated control stream.
const BROKEN_NOTICE_RETRY: ControlRetry = ControlRetry {
    attempts: 3,
    attempt_timeout: Some(Duration::from_millis(500)),
    backoff: |attempt| Duration::from_millis(20 * (u64::from(attempt) + 1)),
    retryable: is_local_control_admission,
};

pub(crate) fn admission_backoff(attempt: u8) -> Duration {
    Duration::from_millis(50 * (u64::from(attempt) + 1))
}

/// Send `message`, retrying each failure `retry` accepts while the Link stays
/// open. An attempt that exceeds `retry.attempt_timeout` fails with
/// `ControlStreamTimeout`.
pub(crate) async fn send_control_retrying(
    link: &dyn LinkHandle,
    message: &ControlMessage,
    retry: &ControlRetry,
) -> Result<(), carrier::CarrierError> {
    let mut attempt = 0;
    loop {
        let sent = link.send_control(message);
        let result = match retry.attempt_timeout {
            Some(limit) => tokio::time::timeout(limit, sent)
                .await
                .unwrap_or(Err(crate::link::LinkError::ControlStreamTimeout)),
            None => sent.await,
        };
        let Err(error) = result.map_err(carrier::CarrierError::from) else {
            return Ok(());
        };
        if attempt + 1 >= retry.attempts || link.is_closed() || !(retry.retryable)(&error) {
            return Err(error);
        }
        tokio::time::sleep((retry.backoff)(attempt)).await;
        attempt += 1;
    }
}

/// Wait for the first authenticated Link without repeatedly scanning the
/// registry. Link registration notifies `CircuitOpenManager`, which is also
/// the lifecycle source used by circuit reconciliation.
pub(crate) async fn wait_for_any_link(
    links: &LinkRegistry,
    opens: &crate::circuit::lease::CircuitOpenManager,
    timeout: std::time::Duration,
) -> Option<Arc<carrier::Link>> {
    let deadline = Instant::now() + timeout;
    loop {
        // Observe the generation before inspecting the registry. If a Link
        // registers concurrently, either this read sees it or the subsequent
        // waiter sees the changed generation; neither outcome loses wakeup.
        let generation = opens.active_generation();
        if let Some(link) = links.snapshot().into_iter().next() {
            return Some(link);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => return None,
            _ = opens.wait_active_change(generation) => {}
        }
    }
}
