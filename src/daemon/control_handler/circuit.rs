//! Circuit lifecycle messages: OPEN and its answers, CLOSE, RENEW and
//! CircuitBroken feedback. Each relays toward the next or previous hop, or
//! resolves the local source or exit state.

use super::{
    ADMISSION_RETRY, ControlHandler, OpenRejectReason, forward_failure_reason,
    send_control_retrying, send_open_reject, send_retryable_open_reject,
};
use crate::{
    circuit::lease::OpenResult,
    circuit::{BindingKey, CircuitError, CircuitId, OpenRequest, RelayBinding, RouterError},
    control::{CircuitBrokenReason, ControlMessage},
};
use ed25519_dalek::VerifyingKey;

impl ControlHandler {
    pub(super) async fn on_open(&self, request: &OpenRequest) {
        let link = &self.link;
        let circuit_id = request.circuit_id;
        match self.router.handle_open(link.as_ref(), request) {
            Ok(Some(binding)) => self.relay_open(request, binding).await,
            Ok(None) => self.accept_open(request).await,
            Err(error) => {
                let retryable = matches!(error, RouterError::MissingNextHop(_));
                tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, error = %error, "circuit OPEN rejected");
                send_open_reject(
                    link.as_ref(),
                    self.identity.as_ref(),
                    circuit_id,
                    retryable,
                    if retryable {
                        OpenRejectReason::MissingNextHop
                    } else {
                        OpenRejectReason::Generic
                    },
                )
                .await;
                self.runtime
                    .state
                    .read()
                    .await
                    .observability
                    .reject(format!("transit:{error}"));
            }
        }
    }

    async fn relay_open(&self, request: &OpenRequest, binding: RelayBinding) {
        let link = &self.link;
        let identity = self.identity.as_ref();
        let circuit_id = request.circuit_id;
        let key = BindingKey::new(link.instance(), circuit_id);
        tracing::info!(incoming_peer_name = %link.peer, incoming_peer_identity = %link.peer_identity, outgoing_peer_name = %binding.outgoing.peer_name(), outgoing_peer_identity = %binding.outgoing.peer_identity(), circuit_id = ?binding.circuit_id, "circuit relay installed");
        if let Err(error) = self.router.install_relay_open(link.clone(), &binding) {
            self.router.abort_relay(key, binding.outgoing.instance());
            tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, error = %error, "circuit relay installation was not committed");
            self.runtime
                .state
                .read()
                .await
                .observability
                .reject(format!("transit:{error}"));
            send_retryable_open_reject(link.as_ref(), identity, circuit_id).await;
            return;
        }
        let forwarded = match request.forwarded() {
            Ok(forwarded) => forwarded,
            Err(error) => {
                self.router.abort_relay(key, binding.outgoing.instance());
                tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit OPEN forwarding rejected");
                send_retryable_open_reject(link.as_ref(), identity, circuit_id).await;
                return;
            }
        };
        if let Err(error) = send_control_retrying(
            binding.outgoing.as_ref(),
            &ControlMessage::Open(forwarded),
            &ADMISSION_RETRY,
        )
        .await
        {
            self.router.abort_relay(key, binding.outgoing.instance());
            tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit OPEN relay failed");
            send_open_reject(
                link.as_ref(),
                identity,
                circuit_id,
                true,
                forward_failure_reason(&error),
            )
            .await;
        }
    }

    /// Install the exit side of a circuit that ends at this node.
    async fn accept_open(&self, request: &OpenRequest) {
        let link = &self.link;
        let identity = self.identity.as_ref();
        let circuit_id = request.circuit_id;
        let source = request.public_key;
        match crate::crypto::open_key(identity, &source, circuit_id, request.ephemeral_public_key) {
            Ok(data_key) => {
                tracing::info!(incoming_peer_name = %link.peer, incoming_peer_identity = %link.peer_identity, circuit_id = ?circuit_id, "circuit exit authorization installed");
                let circuits = &self.runtime.circuits;
                circuits
                    .sessions
                    .install_open(link.instance(), circuit_id, source, data_key);
                circuits
                    .return_flows
                    .install_circuit(link.instance(), circuit_id, data_key);
                let acknowledgment = ControlMessage::open_ack(identity, circuit_id);
                if let Err(error) =
                    send_control_retrying(link.as_ref(), &acknowledgment, &ADMISSION_RETRY).await
                {
                    tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit OPEN acknowledgement send failed");
                }
            }
            Err(error) => {
                tracing::warn!(circuit_id = ?circuit_id, error = %error, "OPEN key installation rejected")
            }
        }
    }

    pub(super) async fn on_open_ack(
        &self,
        message: &ControlMessage,
        circuit_id: CircuitId,
        public_key: &VerifyingKey,
    ) {
        let link = &self.link;
        if let Some((key, previous)) = self.router.upstream(link.instance(), circuit_id) {
            if let Err(error) =
                send_control_retrying(previous.as_ref(), message, &ADMISSION_RETRY).await
            {
                self.router.abort_relay(key, link.instance());
                tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit OPEN acknowledgement relay failed");
                send_open_reject(
                    previous.as_ref(),
                    self.identity.as_ref(),
                    circuit_id,
                    true,
                    forward_failure_reason(&error),
                )
                .await;
            }
        } else if !message.verify() {
            tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, "discarded invalid circuit OPEN acknowledgement signature");
        } else if !self.runtime.circuits.opens.resolve(
            link.instance(),
            circuit_id,
            public_key,
            OpenResult::Acknowledged,
        ) {
            tracing::debug!(peer_name = %link.peer, circuit_id = ?circuit_id, "ignored stale circuit OPEN acknowledgement");
        }
    }

    pub(super) async fn on_open_reject(
        &self,
        message: &ControlMessage,
        circuit_id: CircuitId,
        retryable: bool,
        reason_code: u16,
        public_key: &VerifyingKey,
    ) {
        let link = &self.link;
        if !message.verify() {
            tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, "discarded invalid circuit OPEN rejection signature");
            return;
        }
        match self
            .router
            .abort_relay_reject(link.instance(), circuit_id, public_key)
        {
            Ok(Some(previous)) => {
                if let Err(error) =
                    send_control_retrying(previous.as_ref(), message, &ADMISSION_RETRY).await
                {
                    tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit OPEN rejection relay failed after local cleanup");
                    send_open_reject(
                        previous.as_ref(),
                        self.identity.as_ref(),
                        circuit_id,
                        true,
                        forward_failure_reason(&error),
                    )
                    .await;
                }
            }
            Ok(None) => {
                if !self.runtime.circuits.opens.resolve(
                    link.instance(),
                    circuit_id,
                    public_key,
                    OpenResult::Rejected {
                        retryable,
                        reason_code,
                    },
                ) {
                    tracing::debug!(%link.peer, circuit_id = ?circuit_id, "ignored stale circuit OPEN rejection");
                }
            }
            Err(error) => {
                tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, %error, "discarded circuit OPEN rejection from outside the downstream path");
            }
        }
    }

    pub(super) async fn on_circuit_close(
        &self,
        message: &ControlMessage,
        circuit_id: CircuitId,
        counter: u64,
        public_key: &VerifyingKey,
    ) {
        let link = &self.link;
        if !message.verify() {
            tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, "discarded invalid circuit CLOSE signature");
            return;
        }
        if let Some(closed) = self.router.close_binding(
            BindingKey::new(link.instance(), circuit_id),
            public_key,
            counter,
        ) {
            self.runtime
                .circuits
                .release_circuit(link.instance(), circuit_id);
            if let Some(next) = closed.outgoing
                && let Err(error) =
                    send_control_retrying(next.outgoing.as_ref(), message, &ADMISSION_RETRY).await
            {
                tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit CLOSE relay failed");
            }
        }
    }

    pub(super) async fn on_circuit_renew(
        &self,
        message: &ControlMessage,
        circuit_id: CircuitId,
        counter: u64,
        public_key: &VerifyingKey,
    ) {
        let link = &self.link;
        let identity = self.identity.as_ref();
        if !message.verify() {
            tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, "discarded invalid circuit RENEW signature");
            return;
        }
        let key = BindingKey::new(link.instance(), circuit_id);
        match self.router.renew_binding(key, public_key, counter) {
            Ok(Some(next)) => {
                if let Err(error) =
                    send_control_retrying(next.as_ref(), message, &ADMISSION_RETRY).await
                {
                    // RENEW arrived from the previous hop, so the failure
                    // feedback goes straight back on `link`.
                    self.router.abort_relay(key, next.instance());
                    let broken = ControlMessage::circuit_broken(
                        identity,
                        circuit_id,
                        CircuitBrokenReason::RelayFailure.into(),
                    );
                    let _ = send_control_retrying(link.as_ref(), &broken, &ADMISSION_RETRY).await;
                    tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit RENEW relay failed");
                }
            }
            Ok(None) => {
                let acknowledgment =
                    ControlMessage::circuit_renew_ack(identity, circuit_id, counter);
                if let Err(error) =
                    send_control_retrying(link.as_ref(), &acknowledgment, &ADMISSION_RETRY).await
                {
                    tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit RENEW acknowledgement send failed");
                }
            }
            Err(CircuitError::StaleRenewal) => {
                // RFC-0046: older counters are idempotently ignored. Do not
                // forward, re-ACK, or send a rejection: the source's waiter
                // only accepts the exact counter it is waiting for.
                tracing::debug!(peer_name = %link.peer, circuit_id = ?circuit_id, "ignored stale circuit RENEW")
            }
            Err(error) => {
                let broken = ControlMessage::circuit_broken(
                    identity,
                    circuit_id,
                    CircuitBrokenReason::RenewRejected.into(),
                );
                if let Err(send_error) =
                    send_control_retrying(link.as_ref(), &broken, &ADMISSION_RETRY).await
                {
                    tracing::debug!(
                        peer_name = %link.peer,
                        circuit_id = ?circuit_id,
                        error = %send_error,
                        "circuit RENEW rejection feedback could not be delivered"
                    );
                }
                tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit RENEW rejected")
            }
        }
    }

    pub(super) async fn on_circuit_renew_ack(
        &self,
        message: &ControlMessage,
        circuit_id: CircuitId,
        counter: u64,
        public_key: &VerifyingKey,
    ) {
        let link = &self.link;
        // Verify before relaying: otherwise a malicious downstream can burn
        // upstream bandwidth/processing with forged acks and probe relay
        // topology.
        //
        // Residual: `verify` proves self-signature only. `upstream` already
        // constrains relay to acks arriving on the circuit's actual
        // downstream link, and the source's `resolve` rejects
        // wrong-key/counter acks, so a forging downstream wastes at most one
        // admitted forward per relay -- the same bound as relayed RENEW and
        // CLOSE, which share this property. Checking the ack against the exit
        // identity would need a path-to-key lookup the circuit layer does not
        // have.
        if !message.verify() {
            tracing::debug!(peer_name = %link.peer, circuit_id = ?circuit_id, "discarded invalid circuit RENEW acknowledgement before relay");
            return;
        }
        if let Some((key, previous)) = self.router.upstream(link.instance(), circuit_id) {
            if let Err(error) =
                send_control_retrying(previous.as_ref(), message, &ADMISSION_RETRY).await
            {
                self.router.abort_relay(key, link.instance());
                let broken = ControlMessage::circuit_broken(
                    self.identity.as_ref(),
                    circuit_id,
                    CircuitBrokenReason::RelayFailure.into(),
                );
                let _ = send_control_retrying(previous.as_ref(), &broken, &ADMISSION_RETRY).await;
                tracing::warn!(peer_name = %link.peer, circuit_id = ?circuit_id, error = %error, "circuit RENEW acknowledgement relay failed");
            }
        } else if !self.runtime.circuits.opens.resolve(
            link.instance(),
            circuit_id,
            public_key,
            OpenResult::RenewAcknowledged { counter },
        ) {
            tracing::debug!(peer_name = %link.peer, circuit_id = ?circuit_id, "ignored stale circuit RENEW acknowledgement");
        }
    }

    pub(super) async fn on_circuit_broken(
        &self,
        message: &ControlMessage,
        circuit_id: CircuitId,
        reason_code: u16,
        public_key: &VerifyingKey,
    ) {
        let link = &self.link;
        let signer_is_first_hop = *public_key == link.peer_key;
        if !message.verify() || !signer_is_first_hop {
            tracing::debug!(peer_name = %link.peer, ?circuit_id, "ignored invalid circuit-broken notification");
        } else if CircuitBrokenReason::try_from(reason_code).is_err() {
            // `CircuitBroken` is transitively trusted: any on-path relay
            // re-signs it, so the source cannot distinguish the origin.
            // Reject unknown reason codes loudly instead of revoking on
            // opaque input; the renewal/lease grace still bounds convergence
            // if a legitimate reason is dropped here.
            tracing::warn!(peer_name = %link.peer, ?circuit_id, reason_code, "ignored circuit-broken notification with unexpected reason");
        } else if let Some((key, previous)) = self.router.upstream(link.instance(), circuit_id) {
            let forwarded =
                ControlMessage::circuit_broken(self.identity.as_ref(), circuit_id, reason_code);
            let send_result =
                send_control_retrying(previous.as_ref(), &forwarded, &ADMISSION_RETRY).await;
            self.router.abort_relay(key, link.instance());
            if let Err(error) = send_result {
                tracing::warn!(peer_name = %link.peer, ?circuit_id, error = %error, "circuit-broken feedback relay failed");
            }
        } else if self
            .runtime
            .circuits
            .opens
            .invalidate_circuit(link.instance(), circuit_id)
        {
            self.runtime
                .circuits
                .release_circuit(link.instance(), circuit_id);
            tracing::info!(peer_name = %link.peer, ?circuit_id, "downstream circuit failure invalidated source snapshot");
        } else {
            tracing::debug!(peer_name = %link.peer, ?circuit_id, "ignored stale circuit-broken notification");
        }
    }
}
