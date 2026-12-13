//! Circuit DNS: name resolution carried inside authenticated circuits. The
//! source side resolves FakeIP domains over a secure route or the direct
//! path; the exit side answers queries from its own upstreams.

use super::*;
use ed25519_dalek::VerifyingKey;

const DNS_QUERY_MAGIC: &[u8; 4] = b"TDQ1";
const DNS_RESPONSE_MAGIC: &[u8; 4] = b"TDR1";
pub(super) const DNS_RESPONSE_CHUNK: usize = 900;
/// Upper bound for in-flight source-side Circuit DNS queries. `pending` is
/// otherwise unbounded per client instance and keyed by wrapping token.
pub(super) const MAX_PENDING_DNS_QUERIES: usize = 256;
pub(super) const MAX_UPSTREAM_DNS_QUERIES: usize = 256;
pub(super) const MAX_CIRCUIT_UPSTREAM_DNS_QUERIES: usize = 32;
/// Upper bound for response chunks per query and bytes per chunk. Real DNS
/// responses are ~73x900B; anything larger is a malicious or corrupt exit.
/// (64 chunks x 900B = 57,600B, so `MAX_DNS_RESPONSE_BYTES` below is a
/// ceiling that reassembly provably cannot reach -- no separate accounting
/// needed on the hot path.)
pub(super) const MAX_DNS_RESPONSE_CHUNKS: u16 = 64;
pub(super) const MAX_DNS_RESPONSE_BYTES: usize = 65535;

pub(super) struct PendingDnsQuery {
    pub(super) link_instance: u64,
    pub(super) circuit_id: CircuitId,
    pub(super) sender: Option<oneshot::Sender<Result<Vec<u8>, String>>>,
    pub(super) chunks: Vec<Option<Vec<u8>>>,
}

#[derive(Default)]
pub(super) struct CircuitDnsState {
    next_token: u64,
    senders: HashMap<(u64, CircuitId), crypto::SenderSession>,
    pub(super) pending: HashMap<u64, PendingDnsQuery>,
    /// Insertion-ordered tokens for oldest-first eviction. Entries go stale
    /// when queries complete or time out; eviction skips missing tokens.
    /// (Token order is not wall-clock order across a `u64` wrap, but eviction
    /// only needs *an* oldest-first approximation under pressure.)
    order: std::collections::VecDeque<u64>,
    upstream_in_flight: HashMap<(u64, CircuitId), usize>,
    upstream_in_flight_total: usize,
}

/// Source-side request correlation for DNS carried inside authenticated
/// Circuits. State is shared across route snapshots, so changing priorities
/// does not duplicate keys or pending responses.
#[derive(Clone, Default)]
pub struct CircuitDnsClient {
    pub(super) state: Arc<parking_lot::Mutex<CircuitDnsState>>,
}

/// Holds admission for one exit-side upstream query until processing ends.
pub(super) struct CircuitDnsUpstreamPermit {
    state: Arc<parking_lot::Mutex<CircuitDnsState>>,
    circuit: (u64, CircuitId),
}

impl Drop for CircuitDnsUpstreamPermit {
    fn drop(&mut self) {
        let mut state = self.state.lock();
        state.upstream_in_flight_total = state.upstream_in_flight_total.saturating_sub(1);
        if let Some(count) = state.upstream_in_flight.get_mut(&self.circuit) {
            *count = count.saturating_sub(1);
        }
        if state.upstream_in_flight.get(&self.circuit) == Some(&0) {
            state.upstream_in_flight.remove(&self.circuit);
        }
    }
}

/// Removes request correlation when its query future is dropped. A timeout
/// already removes the token explicitly, but callers can also cancel the
/// future while a Circuit response is in flight (for example during DNS
/// listener shutdown).
pub(super) struct PendingDnsRegistration {
    state: Arc<parking_lot::Mutex<CircuitDnsState>>,
    token: u64,
}

impl PendingDnsRegistration {
    pub(super) fn new(state: Arc<parking_lot::Mutex<CircuitDnsState>>, token: u64) -> Self {
        Self { state, token }
    }
}

impl Drop for PendingDnsRegistration {
    fn drop(&mut self) {
        self.state.lock().pending.remove(&self.token);
    }
}

impl CircuitDnsClient {
    pub(super) fn try_acquire_upstream(
        &self,
        link_instance: u64,
        circuit_id: CircuitId,
    ) -> Option<CircuitDnsUpstreamPermit> {
        let circuit = (link_instance, circuit_id);
        let mut state = self.state.lock();
        if state.upstream_in_flight_total >= MAX_UPSTREAM_DNS_QUERIES
            || state.upstream_in_flight.get(&circuit).copied().unwrap_or(0)
                >= MAX_CIRCUIT_UPSTREAM_DNS_QUERIES
        {
            return None;
        }
        state.upstream_in_flight_total += 1;
        *state.upstream_in_flight.entry(circuit).or_default() += 1;
        Some(CircuitDnsUpstreamPermit {
            state: self.state.clone(),
            circuit,
        })
    }

    pub(super) async fn query(
        &self,
        binding: &SecureRoute,
        upstream: &crate::config::DnsServer,
        wire: &[u8],
    ) -> Result<Vec<u8>, String> {
        if !binding.healthy.load(Ordering::Acquire) || !binding.send_gate.load(Ordering::Acquire) {
            return Err("Circuit DNS candidate is no longer healthy".into());
        }
        let (token, receiver, frame) = {
            let mut state = self.state.lock();
            state.next_token = state.next_token.wrapping_add(1).max(1);
            let token = state.next_token;
            if state.pending.len() >= MAX_PENDING_DNS_QUERIES {
                // Evict oldest-first; tell the victim its query is gone
                // instead of leaving it hanging until timeout.
                while let Some(oldest) = state.order.pop_front() {
                    if let Some(victim) = state.pending.remove(&oldest) {
                        if let Some(sender) = victim.sender {
                            let _ =
                                sender.send(Err("Circuit DNS query evicted under pressure".into()));
                        }
                        break;
                    }
                }
            }
            // The order queue goes stale as queries complete or time out
            // (their tokens are removed from `pending` elsewhere). Compact it
            // so eviction scans stay O(cap), not O(history).
            if state.order.len() > 2 * MAX_PENDING_DNS_QUERIES {
                let live: HashSet<u64> = state.pending.keys().copied().collect();
                state.order.retain(|token| live.contains(token));
            }
            let payload = encode_dns_query(token, upstream, wire)?;
            if !user_packet_fits_current_budget(
                payload.len(),
                binding.send_budget.load(Ordering::Acquire),
            ) {
                return Err("DNS query exceeds the active Circuit MTU".into());
            }
            let (sender, receiver) = oneshot::channel();
            state.pending.insert(
                token,
                PendingDnsQuery {
                    link_instance: binding.link.instance(),
                    circuit_id: binding.circuit_id,
                    sender: Some(sender),
                    chunks: Vec::new(),
                },
            );
            state.order.push_back(token);
            let sender = state
                .senders
                .entry((binding.link.instance(), binding.circuit_id))
                .or_insert_with(|| {
                    crypto::SenderSession::dns_from_key(binding.circuit_id, binding.data_key)
                });
            let frame = sender
                .encrypt(&payload)
                .map_err(|error| error.to_string())?
                .to_vec();
            (token, receiver, frame)
        };
        let _pending = PendingDnsRegistration::new(self.state.clone(), token);
        if let Err(error) = binding.link.send_forward(&frame) {
            return Err(error.to_string());
        }
        match tokio::time::timeout(std::time::Duration::from_secs(5), receiver).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("Circuit DNS response was canceled".into()),
            Err(_) => Err("Circuit DNS response timed out".into()),
        }
    }

    pub(super) fn complete(
        &self,
        link_instance: u64,
        circuit_id: CircuitId,
        payload: &[u8],
    ) -> Result<(), String> {
        let (token, status, index, total, chunk) = decode_dns_response(payload)?;
        let mut state = self.state.lock();
        let Some(pending) = state.pending.get_mut(&token) else {
            return Err("unknown or expired Circuit DNS token".into());
        };
        if pending.link_instance != link_instance || pending.circuit_id != circuit_id {
            return Err("Circuit DNS response belongs to a different circuit".into());
        }
        if status != 0 {
            let error = String::from_utf8_lossy(chunk).into_owned();
            if let Some(sender) = pending.sender.take() {
                let _ = sender.send(Err(error));
            }
            state.pending.remove(&token);
            return Ok(());
        }
        if total == 0
            || total > MAX_DNS_RESPONSE_CHUNKS
            || index >= total
            || chunk.len() > DNS_RESPONSE_CHUNK
        {
            // Keep state for recovery: DATAGRAMs are unreliable and
            // unordered, so a corrupt chunk must not kill a query that later
            // valid chunks can still assemble (`try_recv` stays pending and
            // the 5s query timeout bounds the wait). See
            // `dns_response_range_and_count_errors_keep_state_for_recovery`.
            return Err("invalid Circuit DNS response chunk range".into());
        }
        if pending.chunks.is_empty() {
            pending.chunks.resize(usize::from(total), None);
        } else if pending.chunks.len() != usize::from(total) {
            // Same recovery rationale as above: an inconsistent count may be
            // a stale/duplicate chunk, not a dead query.
            return Err("inconsistent Circuit DNS response chunk count".into());
        }
        pending.chunks[usize::from(index)] = Some(chunk.to_vec());
        debug_assert!(
            pending.chunks.iter().flatten().map(Vec::len).sum::<usize>() <= MAX_DNS_RESPONSE_BYTES,
            "chunk/total caps bound reassembly below the byte ceiling"
        );
        if pending.chunks.iter().all(Option::is_some) {
            let mut response = Vec::new();
            for chunk in &mut pending.chunks {
                response.extend(chunk.take().expect("all chunks were checked"));
            }
            if let Some(sender) = pending.sender.take() {
                let _ = sender.send(Ok(response));
            }
            state.pending.remove(&token);
        }
        Ok(())
    }

    pub fn remove_link(&self, link_instance: u64) {
        let mut state = self.state.lock();
        state
            .senders
            .retain(|(instance, _), _| *instance != link_instance);
        fail_pending(&mut state, |query| query.link_instance == link_instance);
    }

    pub fn remove_circuit(&self, link_instance: u64, circuit_id: CircuitId) {
        let mut state = self.state.lock();
        state.senders.remove(&(link_instance, circuit_id));
        fail_pending(&mut state, |query| {
            query.link_instance == link_instance && query.circuit_id == circuit_id
        });
    }
}

fn fail_pending(state: &mut CircuitDnsState, matches: impl Fn(&PendingDnsQuery) -> bool) {
    let tokens = state
        .pending
        .iter()
        .filter_map(|(token, query)| matches(query).then_some(*token))
        .collect::<Vec<_>>();
    for token in tokens {
        if let Some(mut query) = state.pending.remove(&token)
            && let Some(sender) = query.sender.take()
        {
            let _ = sender.send(Err("Circuit closed before DNS response".into()));
        }
    }
}

pub(super) fn encode_dns_query(
    token: u64,
    upstream: &crate::config::DnsServer,
    wire: &[u8],
) -> Result<Vec<u8>, String> {
    let mut payload = Vec::with_capacity(31 + wire.len());
    payload.extend_from_slice(DNS_QUERY_MAGIC);
    payload.extend_from_slice(&token.to_be_bytes());
    match upstream.ip() {
        IpAddr::V4(address) => {
            payload.push(4);
            payload.extend_from_slice(&[0; 12]);
            payload.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            payload.push(6);
            payload.extend_from_slice(&address.octets());
        }
    }
    payload.extend_from_slice(&upstream.port().to_be_bytes());
    payload.extend_from_slice(wire);
    Ok(payload)
}

pub(super) fn decode_dns_query(
    payload: &[u8],
) -> Result<(u64, crate::config::DnsServer, &[u8]), String> {
    if payload.len() < 31 || &payload[..4] != DNS_QUERY_MAGIC {
        return Err("malformed Circuit DNS query".into());
    }
    let token = u64::from_be_bytes(payload[4..12].try_into().expect("token length"));
    let ip = match payload[12] {
        4 => IpAddr::V4(Ipv4Addr::new(
            payload[25],
            payload[26],
            payload[27],
            payload[28],
        )),
        6 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&payload[13..29]).expect("IPv6 length"),
        )),
        _ => return Err("invalid Circuit DNS upstream address family".into()),
    };
    let port = u16::from_be_bytes([payload[29], payload[30]]);
    if port == 0 {
        return Err("invalid Circuit DNS upstream port".into());
    }
    Ok((
        token,
        crate::config::DnsServer::from_socket_addr(std::net::SocketAddr::new(ip, port)),
        &payload[31..],
    ))
}

pub(super) fn encode_dns_response(
    token: u64,
    status: u8,
    index: u16,
    total: u16,
    chunk: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(17 + chunk.len());
    payload.extend_from_slice(DNS_RESPONSE_MAGIC);
    payload.extend_from_slice(&token.to_be_bytes());
    payload.push(status);
    payload.extend_from_slice(&index.to_be_bytes());
    payload.extend_from_slice(&total.to_be_bytes());
    payload.extend_from_slice(chunk);
    payload
}

pub(super) fn decode_dns_response(payload: &[u8]) -> Result<(u64, u8, u16, u16, &[u8]), String> {
    if payload.len() < 17 || &payload[..4] != DNS_RESPONSE_MAGIC {
        return Err("malformed Circuit DNS response".into());
    }
    Ok((
        u64::from_be_bytes(payload[4..12].try_into().expect("token length")),
        payload[12],
        u16::from_be_bytes([payload[13], payload[14]]),
        u16::from_be_bytes([payload[15], payload[16]]),
        &payload[17..],
    ))
}

pub(super) async fn resolve_overlay_dns(
    request: crate::fake_ip::OverlayDnsRequest,
    snapshot: Arc<RouteSnapshot>,
    client: CircuitDnsClient,
    opens: CircuitOpenManager,
    allow_fallback: bool,
) {
    let candidates = snapshot.domain_candidates(&request.domain);
    if candidates.is_empty() {
        let hint = crate::fake_ip::FakeRouteHint {
            domain: request.domain.clone(),
            preferred_route: None,
        };
        for destination in
            snapshot.ensure_candidates(IpAddr::V4(Ipv4Addr::UNSPECIFIED), Some(&hint))
        {
            opens.request_ensure(destination);
        }
    }
    let mut errors = Vec::new();
    let mut direct_attempted = false;
    for candidate in candidates {
        match candidate {
            DomainResolutionCandidate::Secure {
                binding,
                upstream_dns,
            } => {
                for upstream in upstream_dns.iter() {
                    match client.query(&binding, upstream, &request.wire).await {
                        Ok(wire) if dns_response_is_success(&wire) => {
                            let _ = request
                                .response
                                .send(Ok(crate::fake_ip::OverlayDnsResponse {
                                    wire,
                                    preferred_route: crate::fake_ip::RoutePreference::Exit(
                                        binding.exit.clone(),
                                    ),
                                }));
                            return;
                        }
                        Ok(_) => errors.push(format!(
                            "{} via {} returned an unsuccessful DNS response",
                            upstream.socket_addr(),
                            binding.exit
                        )),
                        Err(error) => errors.push(format!(
                            "{} via {} failed: {error}",
                            upstream.socket_addr(),
                            binding.exit
                        )),
                    }
                }
            }
            DomainResolutionCandidate::Direct { .. } => {
                direct_attempted = true;
                if let Some(wire) = query_direct_dns(&request, &mut errors).await {
                    let _ = request
                        .response
                        .send(Ok(crate::fake_ip::OverlayDnsResponse {
                            wire,
                            preferred_route: crate::fake_ip::RoutePreference::Direct,
                        }));
                    return;
                }
            }
        }
    }
    if allow_fallback
        && !direct_attempted
        && let Some(wire) = query_direct_dns(&request, &mut errors).await
    {
        let _ = request
            .response
            .send(Ok(crate::fake_ip::OverlayDnsResponse {
                wire,
                preferred_route: crate::fake_ip::RoutePreference::Direct,
            }));
        return;
    }
    let reason = if errors.is_empty() {
        "no healthy domain route candidate".to_owned()
    } else {
        errors.join(" | ")
    };
    let _ = request.response.send(Err(reason));
}

async fn query_direct_dns(
    request: &crate::fake_ip::OverlayDnsRequest,
    errors: &mut Vec<String>,
) -> Option<Vec<u8>> {
    for upstream in &request.upstreams {
        match crate::fake_ip::query_upstream(upstream, &request.wire).await {
            Ok(message) => match message.to_vec() {
                Ok(wire) if dns_response_is_success(&wire) => return Some(wire),
                Ok(_) => errors.push(format!(
                    "{} via local direct returned an unsuccessful DNS response",
                    upstream.socket_addr()
                )),
                Err(error) => errors.push(format!(
                    "{} via local direct returned invalid DNS: {error}",
                    upstream.socket_addr()
                )),
            },
            Err(error) => errors.push(format!(
                "{} via local direct failed: {error}",
                upstream.socket_addr()
            )),
        }
    }
    None
}

fn dns_response_is_success(wire: &[u8]) -> bool {
    hickory_proto::op::Message::from_vec(wire).is_ok_and(|message| {
        matches!(
            message.metadata.response_code,
            hickory_proto::op::ResponseCode::NoError | hickory_proto::op::ResponseCode::NXDomain
        )
    })
}

/// Exit side: answers one Circuit DNS query from a permitted upstream and
/// streams the response back in chunks under the circuit's DNS return key.
pub(super) fn serve_query(
    context: &SecureReceiveContext,
    link: &Arc<Link>,
    circuit_id: CircuitId,
    source: &VerifyingKey,
    query: &[u8],
) {
    let (token, upstream, wire) = match decode_dns_query(query) {
        Ok(query) => query,
        Err(reason) => {
            context.metrics.reject("dns:malformed_query");
            tracing::debug!(%reason, ?circuit_id, "Circuit DNS query rejected");
            return;
        }
    };
    if !context.egress.authorize_dns_upstream(source, upstream.ip()) {
        return;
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
        return;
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
            let Some(frame) =
                return_flows.encrypt_dns_return(response_link.instance(), circuit_id, &payload)
            else {
                metrics.reject("dns:return_no_session");
                return;
            };
            if response_link.send_forward(&frame).is_err() {
                metrics.reject("dns:return_send_failed");
                return;
            }
        }
    });
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DnsServer;
    use crate::fake_ip::{OverlayDnsRequest, RoutePreference};
    use hickory_proto::{op::Query, rr::Name};

    async fn authenticated_test_link() -> (Arc<crate::carrier::Link>, crate::carrier::LinkEndpoint)
    {
        let pair = crate::test_support::link_pair().await;
        (pair.client_link, pair.client_endpoint)
    }

    #[test]
    fn dns_codecs_cover_both_address_families_and_rejections() {
        let v4 = crate::config::DnsServer::from_socket_addr("192.0.2.53:53".parse().unwrap());
        let v6 = crate::config::DnsServer::from_socket_addr("[2001:db8::53]:5353".parse().unwrap());
        let v4_payload = encode_dns_query(7, &v4, b"query").unwrap();
        assert_eq!(
            decode_dns_query(&v4_payload).unwrap(),
            (7, v4, &b"query"[..])
        );
        let v6_payload = encode_dns_query(8, &v6, b"query6").unwrap();
        assert_eq!(
            decode_dns_query(&v6_payload).unwrap(),
            (8, v6, &b"query6"[..])
        );

        assert!(decode_dns_query(&[]).is_err());
        assert!(decode_dns_query(b"bad").is_err());
        let mut invalid_family = v4_payload.clone();
        invalid_family[12] = 5;
        assert!(decode_dns_query(&invalid_family).is_err());
        let mut invalid_port = v4_payload;
        invalid_port[29..31].copy_from_slice(&0_u16.to_be_bytes());
        assert!(decode_dns_query(&invalid_port).is_err());

        let response = encode_dns_response(9, 0, 1, 2, b"chunk");
        assert_eq!(
            decode_dns_response(&response).unwrap(),
            (9, 0, 1, 2, &b"chunk"[..])
        );
        assert!(decode_dns_response(&[]).is_err());
        assert!(decode_dns_response(b"bad").is_err());
    }

    #[test]
    fn dns_response_chunks_are_bounded_but_keep_state_for_recovery() {
        let client = CircuitDnsClient::default();
        let (sender, mut receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            7,
            PendingDnsQuery {
                link_instance: 1,
                circuit_id: CircuitId([7; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        // More chunks than any real DNS response may carry.
        assert!(
            client
                .complete(
                    1,
                    CircuitId([7; 16]),
                    &encode_dns_response(7, 0, 0, MAX_DNS_RESPONSE_CHUNKS + 1, b"x")
                )
                .is_err()
        );
        // Range errors keep state: the DATAGRAM channel is unreliable, so a
        // corrupt chunk must not kill a query that later valid chunks can
        // still assemble. The waiter stays pending...
        assert!(client.state.lock().pending.contains_key(&7));
        assert!(receiver.try_recv().is_err());
        // ...and a subsequent error-status chunk still resolves it.
        assert!(
            client
                .complete(
                    1,
                    CircuitId([7; 16]),
                    &encode_dns_response(7, 1, 0, 1, b"upstream failed")
                )
                .is_ok()
        );
        assert_eq!(
            receiver.blocking_recv().unwrap().unwrap_err(),
            "upstream failed"
        );
        assert!(!client.state.lock().pending.contains_key(&7));

        // A chunk larger than the encoder ever emits is rejected the same
        // way: error reported, state kept.
        let (sender, _receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            8,
            PendingDnsQuery {
                link_instance: 1,
                circuit_id: CircuitId([8; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        let big = vec![0u8; DNS_RESPONSE_CHUNK + 1];
        assert!(
            client
                .complete(
                    1,
                    CircuitId([8; 16]),
                    &encode_dns_response(8, 0, 0, 1, &big)
                )
                .is_err()
        );
        assert!(client.state.lock().pending.contains_key(&8));
    }

    #[test]
    fn dns_response_requires_exact_link_and_circuit_binding() {
        let client = CircuitDnsClient::default();
        let (sender, mut receiver) = oneshot::channel();
        let circuit_id = CircuitId([7; 16]);
        client.state.lock().pending.insert(
            7,
            PendingDnsQuery {
                link_instance: 1,
                circuit_id,
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        let success = encode_dns_response(7, 0, 0, 1, b"answer");
        assert!(client.complete(1, CircuitId([8; 16]), &success).is_err());
        assert!(client.complete(2, circuit_id, &success).is_err());
        let error = encode_dns_response(7, 1, 0, 1, b"wrong circuit");
        assert!(client.complete(1, CircuitId([8; 16]), &error).is_err());
        assert!(client.complete(2, circuit_id, &error).is_err());
        assert!(client.state.lock().pending.contains_key(&7));
        assert!(receiver.try_recv().is_err());
        client.complete(1, circuit_id, &success).unwrap();
        assert_eq!(receiver.blocking_recv().unwrap().unwrap(), b"answer");
        assert!(!client.state.lock().pending.contains_key(&7));
    }

    #[test]
    fn upstream_dns_admission_is_bounded_and_released() {
        let client = CircuitDnsClient::default();
        let circuit_id = CircuitId([7; 16]);
        let mut permits = (0..MAX_CIRCUIT_UPSTREAM_DNS_QUERIES)
            .map(|_| client.try_acquire_upstream(1, circuit_id).unwrap())
            .collect::<Vec<_>>();
        assert!(client.try_acquire_upstream(1, circuit_id).is_none());
        let other = client.try_acquire_upstream(2, CircuitId([8; 16])).unwrap();
        drop(permits.pop());
        assert!(client.try_acquire_upstream(1, circuit_id).is_some());
        drop(permits);
        drop(other);
        assert!(client.state.lock().upstream_in_flight.is_empty());
        assert_eq!(client.state.lock().upstream_in_flight_total, 0);

        let client = CircuitDnsClient::default();
        client.state.lock().upstream_in_flight_total = MAX_UPSTREAM_DNS_QUERIES - 1;
        let permit = client.try_acquire_upstream(1, circuit_id).unwrap();
        assert!(client.try_acquire_upstream(2, CircuitId([8; 16])).is_none());
        drop(permit);
        assert!(client.try_acquire_upstream(2, CircuitId([8; 16])).is_some());
    }

    #[test]
    fn dns_completion_reassembles_errors_and_cleans_up_closed_circuits() {
        let client = CircuitDnsClient::default();
        let (sender, receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            9,
            PendingDnsQuery {
                link_instance: 1,
                circuit_id: CircuitId([9; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        assert!(
            client
                .complete(
                    1,
                    CircuitId([9; 16]),
                    &encode_dns_response(9, 0, 1, 2, b" world")
                )
                .is_ok()
        );
        assert!(
            client
                .complete(
                    1,
                    CircuitId([9; 16]),
                    &encode_dns_response(9, 0, 0, 2, b"hello")
                )
                .is_ok()
        );
        assert_eq!(receiver.blocking_recv().unwrap().unwrap(), b"hello world");
        assert!(
            client
                .complete(
                    1,
                    CircuitId([9; 16]),
                    &encode_dns_response(9, 0, 0, 1, b"late")
                )
                .is_err()
        );

        let (sender, receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            10,
            PendingDnsQuery {
                link_instance: 2,
                circuit_id: CircuitId([10; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        assert!(
            client
                .complete(
                    2,
                    CircuitId([10; 16]),
                    &encode_dns_response(10, 1, 0, 1, b"upstream failed")
                )
                .is_ok()
        );
        assert_eq!(
            receiver.blocking_recv().unwrap().unwrap_err(),
            "upstream failed"
        );

        let (sender, _receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            11,
            PendingDnsQuery {
                link_instance: 3,
                circuit_id: CircuitId([11; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        assert!(
            client
                .complete(
                    3,
                    CircuitId([11; 16]),
                    &encode_dns_response(11, 0, 0, 0, b"")
                )
                .is_err()
        );
        assert!(
            client
                .complete(
                    3,
                    CircuitId([11; 16]),
                    &encode_dns_response(11, 0, 1, 1, b"")
                )
                .is_err()
        );
        assert!(
            client
                .complete(
                    3,
                    CircuitId([11; 16]),
                    &encode_dns_response(11, 0, 0, 2, b"a")
                )
                .is_ok()
        );
        assert!(
            client
                .complete(
                    3,
                    CircuitId([11; 16]),
                    &encode_dns_response(11, 0, 1, 3, b"b")
                )
                .is_err()
        );

        let mut receivers = Vec::new();
        for (token, link_instance, circuit_id) in [
            (20, 7, CircuitId([20; 16])),
            (21, 7, CircuitId([21; 16])),
            (22, 8, CircuitId([22; 16])),
        ] {
            let (sender, receiver) = oneshot::channel();
            receivers.push(receiver);
            client.state.lock().pending.insert(
                token,
                PendingDnsQuery {
                    link_instance,
                    circuit_id,
                    sender: Some(sender),
                    chunks: Vec::new(),
                },
            );
        }
        client.remove_circuit(7, CircuitId([20; 16]));
        assert!(receivers.remove(0).blocking_recv().unwrap().is_err());
        client.remove_link(7);
        assert!(receivers.remove(0).blocking_recv().unwrap().is_err());
        client.remove_circuit(8, CircuitId([22; 16]));
        assert!(receivers.remove(0).blocking_recv().unwrap().is_err());
    }

    #[tokio::test]
    async fn dns_query_rejects_unhealthy_gated_and_oversized_bindings() {
        let (link, endpoint) = authenticated_test_link().await;
        let binding = SecureRoute {
            prefix: "192.0.2.0/24".parse().unwrap(),
            exit: "exit".into(),
            priority: 100,
            link,
            circuit_id: CircuitId([31; 16]),
            data_key: chacha20poly1305::Key::from([31; 32]),
            healthy: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            lease_epoch: 1,
            send_gate: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            send_budget: Arc::new(std::sync::atomic::AtomicUsize::new(1200)),
        };
        let upstream = crate::config::DnsServer::from_socket_addr("192.0.2.53:53".parse().unwrap());
        let client = CircuitDnsClient::default();
        assert!(client.query(&binding, &upstream, b"query").await.is_err());
        binding.healthy.store(true, Ordering::Release);
        binding.send_gate.store(false, Ordering::Release);
        assert!(client.query(&binding, &upstream, b"query").await.is_err());
        binding.send_gate.store(true, Ordering::Release);
        binding.send_budget.store(1, Ordering::Release);
        assert!(client.query(&binding, &upstream, b"query").await.is_err());
        endpoint.close(0u32.into(), b"test complete");
    }

    #[tokio::test]
    async fn dns_query_reports_carrier_send_failures() {
        let (link, endpoint) = authenticated_test_link().await;
        let binding = SecureRoute {
            prefix: "192.0.2.0/24".parse().unwrap(),
            exit: "exit".into(),
            priority: 100,
            link: link.clone(),
            circuit_id: CircuitId([32; 16]),
            data_key: chacha20poly1305::Key::from([32; 32]),
            healthy: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            lease_epoch: 1,
            send_gate: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            send_budget: Arc::new(std::sync::atomic::AtomicUsize::new(1200)),
        };
        let upstream = crate::config::DnsServer::from_socket_addr("192.0.2.53:53".parse().unwrap());
        let client = CircuitDnsClient::default();
        link.close("dns query carrier failure");
        let error = client
            .query(&binding, &upstream, b"query")
            .await
            .unwrap_err();
        assert!(!error.is_empty());
        assert!(client.state.lock().pending.is_empty());
        endpoint.close(0u32.into(), b"test complete");
    }

    #[tokio::test]
    async fn dns_response_chunks_reassemble_out_of_order() {
        let client = CircuitDnsClient::default();
        let (sender, receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            7,
            PendingDnsQuery {
                link_instance: 1,
                circuit_id: CircuitId([2; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        client
            .complete(
                1,
                CircuitId([2; 16]),
                &encode_dns_response(7, 0, 1, 2, b"world"),
            )
            .unwrap();
        client
            .complete(
                1,
                CircuitId([2; 16]),
                &encode_dns_response(7, 0, 0, 2, b"hello "),
            )
            .unwrap();
        assert_eq!(receiver.await.unwrap().unwrap(), b"hello world");
    }

    #[tokio::test]
    async fn cancelled_dns_query_registration_removes_its_pending_token() {
        let client = CircuitDnsClient::default();
        let (sender, _receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            6,
            PendingDnsQuery {
                link_instance: 1,
                circuit_id: CircuitId([1; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        let state = client.state.clone();
        let task = tokio::spawn(async move {
            let _registration = PendingDnsRegistration::new(state, 6);
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(client.state.lock().pending.is_empty());
    }

    #[test]
    fn dns_query_codec_preserves_upstream_and_wire() {
        let server =
            crate::config::DnsServer::from_socket_addr("[2001:db8::53]:5353".parse().unwrap());
        let payload = encode_dns_query(9, &server, b"query").unwrap();
        let (token, decoded, wire) = decode_dns_query(&payload).unwrap();
        assert_eq!(token, 9);
        assert_eq!(decoded.socket_addr(), server.socket_addr());
        assert_eq!(wire, b"query");
    }

    #[test]
    fn dns_codecs_reject_bad_magic_family_port_and_chunk_headers() {
        let server = crate::config::DnsServer::from_socket_addr("203.0.113.53:53".parse().unwrap());
        let mut query = encode_dns_query(9, &server, b"query").unwrap();
        assert!(decode_dns_query(&query[..30]).is_err());
        query[12] = 9;
        assert!(decode_dns_query(&query).is_err());
        let mut query = encode_dns_query(9, &server, b"query").unwrap();
        query[29] = 0;
        query[30] = 0;
        assert!(decode_dns_query(&query).is_err());
        assert!(decode_dns_query(b"bad").is_err());

        let response = encode_dns_response(9, 0, 0, 1, b"ok");
        assert_eq!(decode_dns_response(&response).unwrap().4, b"ok");
        assert!(decode_dns_response(&response[..16]).is_err());
        assert!(decode_dns_response(b"bad").is_err());
    }

    #[tokio::test]
    async fn dns_response_errors_fail_pending_queries_and_remove_the_token() {
        let client = CircuitDnsClient::default();
        let (sender, receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            11,
            PendingDnsQuery {
                link_instance: 4,
                circuit_id: CircuitId([4; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );

        client
            .complete(
                4,
                CircuitId([4; 16]),
                &encode_dns_response(11, 1, 0, 1, b"upstream failed"),
            )
            .unwrap();
        assert_eq!(receiver.await.unwrap(), Err("upstream failed".into()));
        assert!(!client.state.lock().pending.contains_key(&11));
        assert!(
            client
                .complete(
                    4,
                    CircuitId([4; 16]),
                    &encode_dns_response(11, 0, 0, 1, b"late")
                )
                .is_err()
        );
    }

    #[test]
    fn dns_response_range_and_count_errors_keep_state_for_recovery() {
        let client = CircuitDnsClient::default();
        let (sender, mut receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            12,
            PendingDnsQuery {
                link_instance: 5,
                circuit_id: CircuitId([5; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );

        assert!(
            client
                .complete(
                    5,
                    CircuitId([5; 16]),
                    &encode_dns_response(12, 0, 0, 0, b"bad")
                )
                .is_err()
        );
        assert!(
            client
                .complete(
                    5,
                    CircuitId([5; 16]),
                    &encode_dns_response(12, 2, 0, 1, b"bad status")
                )
                .is_ok()
        );
        assert!(receiver.try_recv().is_ok());

        let (sender, mut receiver) = oneshot::channel();
        client.state.lock().pending.insert(
            13,
            PendingDnsQuery {
                link_instance: 6,
                circuit_id: CircuitId([6; 16]),
                sender: Some(sender),
                chunks: Vec::new(),
            },
        );
        client
            .complete(
                6,
                CircuitId([6; 16]),
                &encode_dns_response(13, 0, 0, 2, b"first"),
            )
            .unwrap();
        assert!(
            client
                .complete(
                    6,
                    CircuitId([6; 16]),
                    &encode_dns_response(13, 0, 0, 3, b"wrong count")
                )
                .is_err()
        );
        client.remove_link(6);
        assert_eq!(
            receiver.try_recv().unwrap(),
            Err("Circuit closed before DNS response".into())
        );
    }

    #[test]
    fn dns_pending_queries_are_failed_by_link_or_circuit_cleanup() {
        let client = CircuitDnsClient::default();
        let (link_sender, mut link_receiver) = oneshot::channel();
        let (circuit_sender, mut circuit_receiver) = oneshot::channel();
        let link_id = CircuitId([7; 16]);
        let circuit_id = CircuitId([8; 16]);
        {
            let mut state = client.state.lock();
            state.pending.insert(
                14,
                PendingDnsQuery {
                    link_instance: 7,
                    circuit_id: link_id,
                    sender: Some(link_sender),
                    chunks: Vec::new(),
                },
            );
            state.pending.insert(
                15,
                PendingDnsQuery {
                    link_instance: 8,
                    circuit_id,
                    sender: Some(circuit_sender),
                    chunks: Vec::new(),
                },
            );
        }
        client.remove_link(7);
        assert_eq!(
            link_receiver.try_recv().unwrap(),
            Err("Circuit closed before DNS response".into())
        );
        client.remove_circuit(8, circuit_id);
        assert_eq!(
            circuit_receiver.try_recv().unwrap(),
            Err("Circuit closed before DNS response".into())
        );
        assert!(client.state.lock().pending.is_empty());
    }

    fn query_wire(id: u16) -> Vec<u8> {
        let mut query = hickory_proto::op::Message::query();
        query.metadata.id = id;
        query.queries.push(Query::query(
            Name::from_ascii("example.test.").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        query.to_vec().unwrap()
    }

    fn make_request(
        upstreams: Vec<DnsServer>,
    ) -> (
        OverlayDnsRequest,
        oneshot::Receiver<Result<crate::fake_ip::OverlayDnsResponse, String>>,
    ) {
        let (response, receiver) = oneshot::channel();
        (
            OverlayDnsRequest {
                domain: "example.test".into(),
                wire: query_wire(7),
                upstreams,
                response,
            },
            receiver,
        )
    }

    #[test]
    fn dns_response_success_accepts_noerror_and_nxdomain_only() {
        for code in [
            hickory_proto::op::ResponseCode::NoError,
            hickory_proto::op::ResponseCode::NXDomain,
        ] {
            let message =
                hickory_proto::op::Message::error_msg(1, hickory_proto::op::OpCode::Query, code);
            assert!(dns_response_is_success(&message.to_vec().unwrap()));
        }
        let failure = hickory_proto::op::Message::error_msg(
            1,
            hickory_proto::op::OpCode::Query,
            hickory_proto::op::ResponseCode::ServFail,
        );
        assert!(!dns_response_is_success(&failure.to_vec().unwrap()));
        assert!(!dns_response_is_success(&[1, 2, 3]));
    }

    #[tokio::test]
    async fn overlay_dns_uses_direct_fallback_and_reports_empty_candidates() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (size, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let query = hickory_proto::op::Message::from_vec(&buffer[..size]).unwrap();
            let mut response =
                hickory_proto::op::Message::response(query.metadata.id, query.metadata.op_code);
            response.queries = query.queries;
            upstream
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let routes = Arc::new(RouteSnapshot::new(Vec::new(), Vec::new()));
        let (request, response) = make_request(vec![DnsServer::from_socket_addr(address)]);
        resolve_overlay_dns(
            request,
            routes.clone(),
            CircuitDnsClient::default(),
            CircuitOpenManager::default(),
            true,
        )
        .await;
        let response = response.await.unwrap().unwrap();
        assert_eq!(response.preferred_route, RoutePreference::Direct);
        upstream_task.await.unwrap();

        let (request, response) = make_request(Vec::new());
        resolve_overlay_dns(
            request,
            routes,
            CircuitDnsClient::default(),
            CircuitOpenManager::default(),
            false,
        )
        .await;
        let result = response.await.unwrap();
        assert!(matches!(
            result,
            Err(reason) if reason == "no healthy domain route candidate"
        ));
    }

    #[tokio::test]
    async fn overlay_dns_reports_unsuccessful_direct_responses() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (size, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let query = hickory_proto::op::Message::from_vec(&buffer[..size]).unwrap();
            let mut response =
                hickory_proto::op::Message::response(query.metadata.id, query.metadata.op_code);
            response.queries = query.queries;
            response.metadata.response_code = hickory_proto::op::ResponseCode::ServFail;
            upstream
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let mut loader = crate::route_sets::RouteSetLoader::new(".");
        let set_id = loader.load_inline("example.test\n").unwrap();
        let routes = Arc::new(
            RouteSnapshot::new_with_domains(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Arc::new(loader.finish()),
            )
            .with_direct_routes(Vec::new(), vec![(set_id, 100)]),
        );
        let (request, response) = make_request(vec![DnsServer::from_socket_addr(address)]);
        resolve_overlay_dns(
            request,
            routes,
            CircuitDnsClient::default(),
            CircuitOpenManager::default(),
            false,
        )
        .await;
        let result = match response.await.unwrap() {
            Ok(_) => panic!("SERVFAIL must fail the overlay DNS request"),
            Err(reason) => reason,
        };
        assert!(result.contains("unsuccessful DNS response"));
        upstream_task.await.unwrap();
    }

    #[tokio::test]
    async fn overlay_dns_reports_direct_upstream_failures() {
        let mut loader = crate::route_sets::RouteSetLoader::new(".");
        let set_id = loader.load_inline("example.test\n").unwrap();
        let routes = Arc::new(
            RouteSnapshot::new_with_domains(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Arc::new(loader.finish()),
            )
            .with_direct_routes(Vec::new(), vec![(set_id, 100)]),
        );
        // Nothing listens on this port: the connected UDP socket fails the
        // exchange immediately (or, at worst, at the two-second upstream
        // timeout), which must surface as a direct-upstream failure.
        let (request, response) = make_request(vec![DnsServer::from_socket_addr(
            "127.0.0.1:1".parse().unwrap(),
        )]);
        resolve_overlay_dns(
            request,
            routes,
            CircuitDnsClient::default(),
            CircuitOpenManager::default(),
            false,
        )
        .await;
        let result = match response.await.unwrap() {
            Ok(_) => panic!("an unreachable direct upstream must fail the overlay DNS request"),
            Err(reason) => reason,
        };
        assert!(result.contains("via local direct failed"));
    }

    #[tokio::test]
    async fn overlay_dns_direct_candidate_succeeds_and_missing_candidates_request_ensure() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (size, peer) = upstream.recv_from(&mut buffer).await.unwrap();
            let query = hickory_proto::op::Message::from_vec(&buffer[..size]).unwrap();
            let mut response =
                hickory_proto::op::Message::response(query.metadata.id, query.metadata.op_code);
            response.queries = query.queries;
            upstream
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let mut loader = crate::route_sets::RouteSetLoader::new(".");
        let set_id = loader.load_inline("example.test\n").unwrap();
        // A direct route candidate is tried before falling back, and its
        // success is reported with the Direct preference.
        let routes = Arc::new(
            RouteSnapshot::new_with_domains(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Arc::new(loader.finish()),
            )
            .with_direct_routes(Vec::new(), vec![(set_id, 100)]),
        );
        let (request, response) = make_request(vec![DnsServer::from_socket_addr(address)]);
        resolve_overlay_dns(
            request,
            routes,
            CircuitDnsClient::default(),
            CircuitOpenManager::default(),
            false,
        )
        .await;
        let response = response.await.unwrap().unwrap();
        assert_eq!(response.preferred_route, RoutePreference::Direct);
        upstream_task.await.unwrap();

        // Domain imports without matching bindings leave no candidates, so
        // the resolver requests circuit admission for every import node.
        let mut loader = crate::route_sets::RouteSetLoader::new(".");
        let set_id = loader.load_inline("example.test\n").unwrap();
        let routes = Arc::new(RouteSnapshot::new_with_domains(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![crate::config::DomainRouteImport {
                set_id,
                candidates: vec![crate::config::RouteCandidate {
                    node: "exit".into(),
                    priority: 100,
                }],
            }],
            Arc::new(loader.finish()),
        ));
        let opens = CircuitOpenManager::default();
        let (request, response) = make_request(Vec::new());
        resolve_overlay_dns(
            request,
            routes,
            CircuitDnsClient::default(),
            opens.clone(),
            false,
        )
        .await;
        assert_eq!(
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                opens.wait_for_ensure_requests()
            )
            .await
            .unwrap(),
            vec!["exit"]
        );
        let result = response.await.unwrap();
        assert!(matches!(
            result,
            Err(reason) if reason == "no healthy domain route candidate"
        ));
    }
}
