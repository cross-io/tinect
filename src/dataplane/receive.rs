//! The secure receive path: one worker per Link relays, decrypts and
//! delivers circuit frames.

use super::*;

pub struct InboundDispatch {
    pub identity: Arc<SigningKey>,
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

pub async fn send_circuit_broken_feedback(
    link: &Arc<Link>,
    identity: &SigningKey,
    circuit_id: CircuitId,
) {
    let message = crate::control::ControlMessage::circuit_broken(
        identity,
        circuit_id,
        crate::control::CircuitBrokenReason::UnknownSession.into(),
    );
    for attempt in 0..CIRCUIT_BROKEN_FEEDBACK_ATTEMPTS {
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            link.send_control(&message),
        )
        .await
        {
            Ok(Ok(())) => return,
            Ok(Err(CarrierError::AdmissionRejected)) | Err(_)
                if attempt + 1 < CIRCUIT_BROKEN_FEEDBACK_ATTEMPTS =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(20 * (attempt as u64 + 1)))
                    .await;
            }
            Ok(Err(error)) => {
                tracing::debug!(
                    peer_name = %link.peer,
                    peer_identity = %link.peer_identity,
                    ?circuit_id,
                    error = %error,
                    "Circuit invalidation feedback could not be delivered"
                );
                return;
            }
            Err(_) => {
                tracing::debug!(
                    peer_name = %link.peer,
                    peer_identity = %link.peer_identity,
                    ?circuit_id,
                    "Circuit invalidation feedback timed out"
                );
                return;
            }
        }
    }
}

pub(super) async fn receive_secure_link<F: FakeIpMode>(
    device: TunDevice,
    link: Arc<Link>,
    context: SecureReceiveContext,
    fake_ip: F,
) {
    let Some(mut receiver) = link.take_forward_receiver().await else {
        tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, "secure Forward receiver was already claimed");
        return;
    };
    let mut reported_circuit_broken = HashMap::new();
    loop {
        let Some(frame) = (tokio::select! {
            _ = link.wait_closed() => return,
            frame = receiver.recv() => frame,
        }) else {
            tracing::info!(peer_name = %link.peer, peer_identity = %link.peer_identity, "physical payload dispatcher stopped");
            return;
        };
        let circuit_id = crypto::frame_circuit_id(frame.as_ref()).ok();
        let relay = circuit_id
            .and_then(|circuit_id| context.circuit_router.next_hop(link.instance(), circuit_id));
        if let Some(outgoing) = relay {
            if let Err(error) = outgoing.send_forward(frame.as_ref())
                && link.should_log_dataplane_warning()
            {
                tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, error = %error, "relay DATAGRAM forwarding failed (further failures are rate-limited)");
            }
            continue;
        }
        let opened = context.sessions.open_data(link.instance(), frame.as_ref());
        let (circuit_id, direction, source, mut packet) = match opened {
            Ok(opened) => opened,
            Err(error @ crypto::CryptoError::UnknownSession) => {
                // Frames from the previous link instance can still be in
                // flight when a QUIC connection reconnects. They are safely
                // discarded until OPEN installs the new receiver state; avoid turning this expected transition into
                // a warning-log I/O hotspot while retaining a metric.
                context.metrics.reject("crypto:no_session");
                if let Some(circuit_id) = circuit_id
                    && should_report_circuit_broken_feedback(
                        &mut reported_circuit_broken,
                        circuit_id,
                        Instant::now(),
                    )
                {
                    // Never block the dataplane receive loop on feedback:
                    // each miss would otherwise spend up to 3x500ms on
                    // control admission while attacker-sprayed circuit IDs
                    // stall legitimate traffic. Background spawns are bounded
                    // by the 4096-entry deduplication table: a full table of
                    // fresh entries suppresses further feedback for one TTL.
                    let feedback_link = link.clone();
                    let feedback_identity = context.identity.clone();
                    context.supervisor.spawn_background(async move {
                        send_circuit_broken_feedback(
                            &feedback_link,
                            &feedback_identity,
                            circuit_id,
                        )
                        .await;
                    });
                }
                tracing::debug!(
                    peer_name = %link.peer,
                    peer_identity = %link.peer_identity,
                    error = %error,
                    "encrypted DATAGRAM dropped before session setup"
                );
                continue;
            }
            Err(error) => {
                if link.should_log_dataplane_warning() {
                    tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, error = %error, "encrypted DATAGRAM rejected (further rejections are rate-limited)");
                }
                continue;
            }
        };
        let fake_destination = match crate::fake_ip::decode_fake_ip_envelope(&mut packet) {
            Ok(fake_destination) => fake_destination,
            Err(reason) => {
                context.metrics.reject("fake_ip:malformed_envelope");
                tracing::debug!(%reason, ?circuit_id, "encrypted DATAGRAM contained a malformed FakeIP envelope");
                continue;
            }
        };
        let fake_forward =
            direction == crypto::DataDirection::Forward && fake_destination.is_some();
        if fake_destination.is_some()
            && matches!(
                direction,
                crypto::DataDirection::DnsForward | crypto::DataDirection::DnsReturn
            )
        {
            context.metrics.reject("fake_ip:envelope_on_dns");
            continue;
        }
        if matches!(
            direction,
            crypto::DataDirection::Return | crypto::DataDirection::DnsReturn
        ) {
            // Return traffic is bound to an established, E2E-authenticated
            // circuit (`is_authorized`) and decrypted with the circuit's
            // directional key. `EgressPolicy` intentionally does not apply
            // here: it authorizes forwarding *to* the internet/local ports at
            // the exit, while return packets travel *back* into the source
            // TUN. Source-address bindings (`bind_addresses`,
            // `routes[].bind`) still apply below via `source_policy`.
            if !context
                .circuit_opens
                .is_authorized(link.instance(), circuit_id)
            {
                context.metrics.reject("return_path:unauthorized_circuit");
                continue;
            }
            if direction == crypto::DataDirection::DnsReturn {
                if let Err(reason) =
                    context
                        .circuit_dns
                        .complete(link.instance(), circuit_id, &packet)
                {
                    context.metrics.reject("dns:return_rejected");
                    tracing::debug!(%reason, ?circuit_id, "Circuit DNS response rejected");
                }
                continue;
            }
            if !fake_ip.restore_circuit_return(&mut packet, fake_destination) {
                context.metrics.reject("fake_ip:return_translation_failed");
                continue;
            }
            if !context.source_policy.authorize(&source, &packet) {
                continue;
            }
            context.metrics.capture(&packet);
            if let Err(error) = device.send(&packet).await {
                tracing::error!(error = %error, "return-path TUN send stopped");
                return;
            }
            context.metrics.tun_tx(packet.len());
            continue;
        }
        let key = BindingKey::new(link.instance(), circuit_id);
        if !context.circuit_router.permits(key, &source) {
            context.metrics.reject("egress:unopened_circuit");
            if link.should_log_dataplane_warning() {
                tracing::warn!(peer_name = %link.peer, peer_identity = %link.peer_identity, circuit_id = ?circuit_id, "encrypted DATAGRAM rejected for unopened circuit (further rejections are rate-limited)");
            }
            continue;
        }
        if direction == crypto::DataDirection::Forward
            && !context.source_policy.authorize(&source, &packet)
        {
            continue;
        }
        context.circuit_router.refresh_binding(key);
        let source_name = context.egress.names.get(&source).unwrap_or(&link.peer);
        context.metrics.circuit_rx(source_name, packet.len());
        if direction == crypto::DataDirection::DnsForward {
            let (token, upstream, wire) = match decode_dns_query(&packet) {
                Ok(query) => query,
                Err(reason) => {
                    context.metrics.reject("dns:malformed_query");
                    tracing::debug!(%reason, ?circuit_id, "Circuit DNS query rejected");
                    continue;
                }
            };
            if !context
                .egress
                .authorize_dns_upstream(&source, upstream.ip())
            {
                continue;
            }
            let Some(upstream_permit) = context
                .circuit_dns
                .try_acquire_upstream(link.instance(), circuit_id)
            else {
                context.metrics.reject("dns:upstream_admission");
                let payload = encode_dns_response(token, 1, 0, 1, b"upstream admission exhausted");
                if let Some(frame) =
                    context
                        .return_flows
                        .encrypt_dns_return(link.instance(), circuit_id, &payload)
                {
                    let _ = link.send_forward(&frame);
                } else {
                    context.metrics.reject("dns:return_no_session");
                }
                continue;
            };
            let wire = wire.to_vec();
            let response_link = link.clone();
            let return_flows = context.return_flows.clone();
            let metrics = context.metrics.clone();
            context.supervisor.spawn_background(async move {
                let _upstream_permit = upstream_permit;
                let result = crate::fake_ip::query_upstream(&upstream, &wire)
                    .await
                    .and_then(|message| message.to_vec().map_err(Into::into));
                let (status, response) = match result {
                    Ok(response) => (0, response),
                    Err(error) => (1, error.to_string().into_bytes()),
                };
                let total = response.len().div_ceil(DNS_RESPONSE_CHUNK).max(1);
                let Ok(total) = u16::try_from(total) else {
                    metrics.reject("dns:response_too_large");
                    return;
                };
                for index in 0..total {
                    let start = usize::from(index) * DNS_RESPONSE_CHUNK;
                    let end = (start + DNS_RESPONSE_CHUNK).min(response.len());
                    let chunk = if start < response.len() {
                        &response[start..end]
                    } else {
                        &[]
                    };
                    let payload = encode_dns_response(token, status, index, total, chunk);
                    let Some(frame) = return_flows.encrypt_dns_return(
                        response_link.instance(),
                        circuit_id,
                        &payload,
                    ) else {
                        metrics.reject("dns:return_no_session");
                        return;
                    };
                    if response_link.send_forward(&frame).is_err() {
                        metrics.reject("dns:return_send_failed");
                        return;
                    }
                }
            });
            continue;
        }
        context.metrics.capture(&packet);
        if !context.egress.authorize(&source, &packet).await {
            continue;
        }
        if fake_forward
            && let Err(reason) = context.return_flows.track_forward(
                &mut packet,
                fake_destination,
                link.clone(),
                circuit_id,
            )
        {
            context.metrics.reject("return_path:track_failed");
            tracing::debug!(%reason, ?circuit_id, "FakeIP packet rejected before ambiguous return-path state");
            continue;
        }
        if let Err(error) = device.send(&packet).await {
            tracing::error!(error = %error, "TUN send stopped");
            return;
        }
        context.metrics.tun_tx(packet.len());
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_broken_feedback_is_deduplicated_and_bounded() {
        let mut seen = HashMap::new();
        let id = CircuitId([8; 16]);
        let now = Instant::now();
        assert!(should_report_circuit_broken_feedback(&mut seen, id, now));
        assert!(!should_report_circuit_broken_feedback(&mut seen, id, now));
        assert!(should_report_circuit_broken_feedback(
            &mut seen,
            id,
            now + circuit_broken_feedback_ttl()
        ));
        for sequence in 0..MAX_CIRCUIT_BROKEN_FEEDBACKS {
            seen.insert(CircuitId((sequence as u128).to_be_bytes()), now);
        }
        assert!(!should_report_circuit_broken_feedback(
            &mut seen,
            CircuitId([0xaa; 16]),
            now
        ));
    }
}
