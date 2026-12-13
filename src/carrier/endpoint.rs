//! QUIC endpoints and the connect/accept entry points that authenticate a
//! Link over them.

use super::{
    AsyncMutex, BareEndpoint, CarrierError, FORWARD_QUEUE_CAPACITY, FecLink, Link, LinkCarrier,
    PmtuState, TopologyDeltaOutbox,
    handshake::{CAP_RELIABLE_TOPOLOGY_STREAM, HandshakeFrame},
    monotonic_millis, next_instance, read_bytes, underlay, write_bytes,
};
use crate::{
    config::{CarrierProtocol, LinkHealthConfig},
    identity::{NodeId, encode_public},
    physical::PhysicalSession,
    priority::{self, PriorityClass},
};
use ed25519_dalek::VerifyingKey;
use parking_lot::Mutex;
use quinn::{ClientConfig, Endpoint, ServerConfig, crypto::rustls::QuicClientConfig};
use rcgen::generate_simple_self_signed;
use rustls::{
    DigitallySignedStruct, Error as RustlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    net::SocketAddr,
    sync::{
        Arc, Once, OnceLock,
        atomic::{AtomicBool, AtomicU64},
    },
    time::Duration,
};
use tokio::sync::{Notify, Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(crate) struct ReceiveIdAllocator {
    active: HashSet<u32>,
    next: u32,
}
impl ReceiveIdAllocator {
    pub(crate) fn allocate(&mut self) -> Option<u32> {
        for _ in 0..u32::MAX {
            self.next = self.next.wrapping_add(1).max(1);
            if self.active.insert(self.next) {
                return Some(self.next);
            }
        }
        None
    }
    pub(crate) fn release(&mut self, id: u32) {
        self.active.remove(&id);
    }
}
static RECEIVE_ID_ALLOCATOR: OnceLock<Mutex<ReceiveIdAllocator>> = OnceLock::new();

pub(super) fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}
#[cfg(test)]
pub fn endpoint(bind: SocketAddr) -> Result<Endpoint, CarrierError> {
    endpoint_with_link_health(bind, &LinkHealthConfig::default())
}
#[cfg(test)]
pub fn endpoint_with_link_health(
    bind: SocketAddr,
    health: &LinkHealthConfig,
) -> Result<Endpoint, CarrierError> {
    endpoint_with_options(CarrierProtocol::Quic, bind, health, None, None)
}
#[cfg(test)]
pub fn endpoint_with_options(
    protocol: CarrierProtocol,
    bind: SocketAddr,
    health: &LinkHealthConfig,
    fwmark: Option<u32>,
    carrier_interface: Option<&str>,
) -> Result<Endpoint, CarrierError> {
    Ok(endpoint_with_options_and_bare(
        protocol,
        bind,
        health,
        fwmark,
        carrier_interface,
        Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
    )?
    .0)
}

pub fn endpoint_with_options_and_bare(
    protocol: CarrierProtocol,
    bind: SocketAddr,
    health: &LinkHealthConfig,
    fwmark: Option<u32>,
    carrier_interface: Option<&str>,
    fake_tcp_reset_key: Option<&[u8]>,
) -> Result<(Endpoint, Option<Arc<BareEndpoint>>), CarrierError> {
    install_crypto_provider();
    let cert = generate_simple_self_signed(vec!["tinect".into()])
        .map_err(|e| CarrierError::Certificate(e.to_string()))?;
    let chain = vec![cert.cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut server = ServerConfig::with_single_cert(chain, key)
        .map_err(|e| CarrierError::Certificate(e.to_string()))?;
    let transport = transport_config(health, protocol, bind.is_ipv4());
    server.transport_config(Arc::new(transport));
    underlay::open_endpoint_with_bare(
        protocol,
        bind,
        server,
        fwmark,
        carrier_interface,
        fake_tcp_reset_key,
    )
}

#[cfg(test)]
pub fn client_config() -> ClientConfig {
    client_config_with_link_health(&LinkHealthConfig::default())
}
#[cfg(test)]
pub fn client_config_with_link_health(health: &LinkHealthConfig) -> ClientConfig {
    client_config_for(health, CarrierProtocol::Quic, true)
}

fn client_config_for(
    health: &LinkHealthConfig,
    protocol: CarrierProtocol,
    is_ipv4: bool,
) -> ClientConfig {
    install_crypto_provider();
    let verifier = Arc::new(AcceptAnyCertificate);
    let crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let mut config = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).expect("valid QUIC TLS config"),
    ));
    let transport = transport_config(health, protocol, is_ipv4);
    config.transport_config(Arc::new(transport));
    config
}

/// Configure physical-link DPLPMTUD identically for incoming and outgoing
/// QUIC connections. Quinn starts at the QUIC-safe 1200-byte UDP payload and
/// probes up to the conservative Ethernet-safe payload ceiling.
fn transport_config(
    health: &LinkHealthConfig,
    protocol: CarrierProtocol,
    is_ipv4: bool,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    // Control messages use one uni stream each. Keep the peer's pre-accept
    // backlog bounded by the combined RFC-0017 writer ceiling (8 S0 + 32
    // normal S1 + one recovery stream) instead of Quinn's larger default.
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(41));
    // DATAGRAM traffic has no stream-level retransmission or flow control;
    // BBR keeps the relay's sending rate from collapsing after transient
    // loss, which is important on long-haul paths.
    let mut bbr = quinn::congestion::BbrConfig::default();
    // Size the initial window for an expected 200 Mbps / 50 ms path:
    // bandwidth-delay-product = 200_000_000 / 8 * 0.050 = 1_250_000 bytes.
    // This avoids spending the short speed-test interval in a tiny-window
    // startup phase; BBR still reduces the window when the path cannot carry
    // this rate.
    bbr.initial_window(1_250_000);
    transport.congestion_controller_factory(std::sync::Arc::new(bbr));
    transport.initial_mtu(crate::mtu::INITIAL_QUIC_PATH_PAYLOAD_SIZE as u16);
    transport.initial_rtt(Duration::from_millis(60));
    transport.send_fairness(false);
    transport.datagram_send_buffer_size(16 * 1024 * 1024);
    transport.datagram_receive_buffer_size(Some(16 * 1024 * 1024));
    let mut discovery = quinn::MtuDiscoveryConfig::default();
    let fake_tcp = matches!(
        protocol,
        CarrierProtocol::QuicFakeTcp | CarrierProtocol::QuicFullFakeTcp
    );
    let upper_bound = crate::mtu::max_quic_path_payload_size(fake_tcp, is_ipv4);
    discovery.upper_bound(upper_bound as u16);
    transport.mtu_discovery_config(Some(discovery));
    transport.keep_alive_interval(Some(Duration::from_secs(health.keepalive_secs)));
    transport.max_idle_timeout(Some(
        quinn::VarInt::from_u32(health.idle_timeout_secs.saturating_mul(1_000) as u32).into(),
    ));
    transport
}

#[cfg(test)]
pub async fn connect(
    endpoint: &Endpoint,
    remote: SocketAddr,
    expected_peer: &str,
    expected_key: &VerifyingKey,
    local_key: &ed25519_dalek::SigningKey,
) -> Result<Link, CarrierError> {
    connect_with_link_health(
        endpoint,
        remote,
        CarrierProtocol::Quic,
        expected_peer,
        expected_key,
        local_key,
        &LinkHealthConfig::default(),
    )
    .await
}
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn connect_with_link_health(
    endpoint: &Endpoint,
    remote: SocketAddr,
    protocol: CarrierProtocol,
    expected_peer: &str,
    expected_key: &VerifyingKey,
    local_key: &ed25519_dalek::SigningKey,
    health: &LinkHealthConfig,
) -> Result<Link, CarrierError> {
    connect_with_link_health_and_bare(
        endpoint,
        None,
        remote,
        protocol,
        expected_peer,
        expected_key,
        local_key,
        health,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn connect_with_link_health_and_bare(
    endpoint: &Endpoint,
    bare_socket: Option<&Arc<BareEndpoint>>,
    remote: SocketAddr,
    protocol: CarrierProtocol,
    expected_peer: &str,
    expected_key: &VerifyingKey,
    local_key: &ed25519_dalek::SigningKey,
    health: &LinkHealthConfig,
) -> Result<Link, CarrierError> {
    connect_with_link_health_and_bare_and_fec(
        endpoint,
        bare_socket,
        remote,
        protocol,
        expected_peer,
        expected_key,
        local_key,
        health,
        0,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_with_link_health_and_bare_and_fec(
    endpoint: &Endpoint,
    bare_socket: Option<&Arc<BareEndpoint>>,
    remote: SocketAddr,
    protocol: CarrierProtocol,
    expected_peer: &str,
    expected_key: &VerifyingKey,
    local_key: &ed25519_dalek::SigningKey,
    health: &LinkHealthConfig,
    repair_rate: u16,
) -> Result<Link, CarrierError> {
    let conn = endpoint
        .connect_with(
            client_config_for(health, protocol, remote.is_ipv4()),
            remote,
            "tinect",
        )?
        .await?;
    // The admission domain starts with the identity exchange, not after it:
    // this is the first S0 writer on this connection and the same gate moves
    // into the Link after authentication succeeds.
    let priority = priority::Gate::default();
    if !priority.admit_stream(PriorityClass::S0, 0).await {
        return Err(CarrierError::AdmissionRejected);
    }
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| CarrierError::Protocol(e.to_string()))?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).expect("OS random source unavailable");
    let sender_receive_id = next_receive_id();
    let hello = HandshakeFrame::sign(
        local_key,
        &nonce,
        sender_receive_id,
        CAP_RELIABLE_TOPOLOGY_STREAM,
        (repair_rate != 0).then_some(repair_rate.min(crate::fec::MAX_RATE_MILLI)),
    );
    write_bytes(&mut send, &hello.encode_hello(&nonce)?).await?;
    let ack = HandshakeFrame::decode_ack(&read_bytes(&mut recv, usize::from(u16::MAX)).await?)?;
    ack.verify_from(expected_key, &nonce)?;
    if ack.capabilities & CAP_RELIABLE_TOPOLOGY_STREAM == 0 {
        return Err(CarrierError::Protocol(
            "peer does not support reliable topology stream".into(),
        ));
    }
    let physical = PhysicalSession::new(local_key, expected_key, &nonce)
        .map_err(|e| CarrierError::Protocol(e.to_string()))?;
    let carrier = if protocol.is_bare_udp() {
        let socket = bare_socket.ok_or_else(|| {
            CarrierError::Protocol("bare UDP endpoint has no shared socket".into())
        })?;
        let receiver = socket.register_receive_id(sender_receive_id)?;
        LinkCarrier::BareUdp {
            socket: socket.clone(),
            remote,
            destination_receive_id: ack.receive_id,
            receiver: AsyncMutex::new(receiver),
            local_receive_id: sender_receive_id,
        }
    } else {
        LinkCarrier::Quic
    };
    let (forward_payloads, forward_receiver) = mpsc::channel(FORWARD_QUEUE_CAPACITY);
    let (capacity_events, _) = broadcast::channel(128);
    Ok(Link {
        peer: expected_peer.into(),
        peer_identity: ack.identity,
        peer_key: *expected_key,
        instance: next_instance(),
        lifecycle_token: crate::link::LinkToken::default(),
        carrier_healthy: AtomicBool::new(false),
        healthy: AtomicBool::new(false),
        connection: conn,
        carrier,
        receive_id: sender_receive_id,
        bare_mtu: AtomicU64::new(if protocol.is_bare_udp() {
            crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u64
        } else {
            0
        }),
        bare_target_upper: if protocol.is_bare_udp() {
            if protocol.is_fake_tcp() {
                if remote.is_ipv4() { 1448 } else { 1428 }
            } else if remote.is_ipv4() {
                1472
            } else {
                1452
            }
        } else {
            0
        },
        pmtu: Mutex::new(PmtuState {
            confirmed_capacity: if protocol.is_bare_udp() {
                crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u16
            } else {
                0
            },
            safe_capacity: if protocol.is_bare_udp() {
                crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u16
            } else {
                0
            },
            lower_bound: if protocol.is_bare_udp() {
                crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u16
            } else {
                0
            },
            upper_bound: if protocol.is_bare_udp() {
                if protocol.is_fake_tcp() {
                    if remote.is_ipv4() { 1444 } else { 1424 }
                } else if remote.is_ipv4() {
                    1468
                } else {
                    1448
                }
            } else {
                0
            },
            active: None,
            consecutive_successes: 0,
            consecutive_failures: 0,
            last_confirmed_at: None,
            next_upward_reprobe_at: None,
            capacity_generation: 1,
            next_attempt_id: 0,
        }),
        pmtu_notify: Arc::new(Notify::new()),
        pmtu_cancel: CancellationToken::new(),
        pmtu_started: AtomicBool::new(false),
        capacity_monitor_started: AtomicBool::new(false),
        quic_observed_capacity: AtomicU64::new(0),
        quic_capacity_generation: AtomicU64::new(1),
        capacity_events,
        tx_datagrams: AtomicU64::new(0),
        tx_bytes: AtomicU64::new(0),
        tx_queue_drops: AtomicU64::new(0),
        datagram_wire_oversize: AtomicU64::new(0),
        stream_admission_rejections: AtomicU64::new(0),
        datagram_admission_rejections: AtomicU64::new(0),
        forward_queue_drops: AtomicU64::new(0),
        tx_errors: AtomicU64::new(0),
        pmtu_local_oversize: AtomicU64::new(0),
        pmtu_queue_pressure: AtomicU64::new(0),
        pmtu_ack_timeouts: AtomicU64::new(0),
        pmtu_peer_teardowns: AtomicU64::new(0),
        pmtu_protocol_errors: AtomicU64::new(0),
        rx_datagrams: AtomicU64::new(0),
        rx_bytes: AtomicU64::new(0),
        fec: FecLink::new(
            repair_rate
                .min(ack.repair_rate.unwrap_or(0))
                .min(crate::fec::MAX_RATE_MILLI),
        ),
        fec_ready: AsyncMutex::new(VecDeque::new()),
        fec_tx_repairs: AtomicU64::new(0),
        fec_rx_sources: AtomicU64::new(0),
        fec_rx_repairs: AtomicU64::new(0),
        fec_recovered: AtomicU64::new(0),
        fec_lost: AtomicU64::new(0),
        fec_discarded: AtomicU64::new(0),
        fec_rate_limited: AtomicU64::new(0),
        fec_reordered: AtomicU64::new(0),
        fec_invalid: AtomicU64::new(0),
        fec_feedback_sent: AtomicU64::new(0),
        fec_feedback_retries: AtomicU64::new(0),
        physical,
        priority,
        s0_stream_writers: Semaphore::new(8),
        s1_stream_writers: Semaphore::new(32),
        recovery_stream_writers: Semaphore::new(1),
        topology_inbound_synced: AtomicBool::new(false),
        topology_outbound_acked: AtomicBool::new(false),
        topology_delta_outbox: AsyncMutex::new(TopologyDeltaOutbox::default()),
        last_tx_millis: AtomicU64::new(monotonic_millis()),
        last_rx_millis: AtomicU64::new(monotonic_millis()),
        last_dataplane_warning_second: AtomicU64::new(u64::MAX),
        forward_payloads,
        forward_receiver: AsyncMutex::new(Some(forward_receiver)),
    })
}
#[cfg(test)]
pub async fn accept(
    endpoint: &Endpoint,
    peers: &BTreeMap<String, crate::config::Peer>,
    accept_connections: bool,
    local_key: &ed25519_dalek::SigningKey,
) -> Result<Link, CarrierError> {
    accept_with_bare(
        endpoint,
        None,
        CarrierProtocol::Quic,
        peers,
        accept_connections,
        local_key,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub async fn accept_with_bare(
    endpoint: &Endpoint,
    bare_socket: Option<&Arc<BareEndpoint>>,
    protocol: CarrierProtocol,
    peers: &BTreeMap<String, crate::config::Peer>,
    accept_connections: bool,
    local_key: &ed25519_dalek::SigningKey,
) -> Result<Link, CarrierError> {
    accept_with_bare_and_fec(
        endpoint,
        bare_socket,
        protocol,
        peers,
        accept_connections,
        local_key,
        0,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn accept_with_bare_and_fec(
    endpoint: &Endpoint,
    bare_socket: Option<&Arc<BareEndpoint>>,
    protocol: CarrierProtocol,
    peers: &BTreeMap<String, crate::config::Peer>,
    accept_connections: bool,
    local_key: &ed25519_dalek::SigningKey,
    repair_rate: u16,
) -> Result<Link, CarrierError> {
    let incoming = endpoint
        .accept()
        .await
        .ok_or(CarrierError::EndpointClosed)?;
    let remote = incoming.remote_address();
    let conn = incoming
        .await
        .map_err(|error| CarrierError::InboundHandshake {
            remote,
            stage: "QUIC transport handshake",
            reason: error.to_string(),
        })?;
    // Keep the handshake acknowledgement in the same per-connection S0
    // admission domain that will later serve this Link.
    let priority = priority::Gate::default();
    let (mut send, mut recv) =
        conn.accept_bi()
            .await
            .map_err(|error| CarrierError::InboundHandshake {
                remote,
                stage: "opening identity stream",
                reason: error.to_string(),
            })?;
    let (hello, nonce) =
        HandshakeFrame::decode_hello(&read_bytes(&mut recv, usize::from(u16::MAX)).await?)
            .map_err(|error| CarrierError::InboundHandshake {
                remote,
                stage: "reading identity hello",
                reason: error.to_string(),
            })?;
    let public_key = encode_public(&hello.public_key);
    let peer_name = peers
        .iter()
        .find_map(|(name, peer)| (peer.public_key == public_key).then_some(name.clone()));
    let Some(peer_name) = peer_name else {
        return Err(CarrierError::Identity(
            "unknown peer cannot establish a link".into(),
        ));
    };
    if !peers[&peer_name].accepts_connections(accept_connections) {
        return Err(CarrierError::Identity(
            "peer is not allowed to connect".into(),
        ));
    }
    if hello.identity != NodeId::of(&hello.public_key) {
        return Err(CarrierError::Identity(
            "peer identity does not match public key".into(),
        ));
    }
    hello.verify(&nonce)?;
    if hello.capabilities & CAP_RELIABLE_TOPOLOGY_STREAM == 0 {
        return Err(CarrierError::Protocol(
            "peer does not support reliable topology stream".into(),
        ));
    }
    let sender_receive_id = next_receive_id();
    let ack = HandshakeFrame::sign(
        local_key,
        &nonce,
        sender_receive_id,
        CAP_RELIABLE_TOPOLOGY_STREAM,
        (repair_rate != 0 && hello.repair_rate.is_some_and(|rate| rate != 0))
            .then_some(repair_rate.min(crate::fec::MAX_RATE_MILLI)),
    );
    if !priority.admit_stream(PriorityClass::S0, 0).await {
        return Err(CarrierError::AdmissionRejected);
    }
    write_bytes(&mut send, &ack.encode_ack()?)
        .await
        .map_err(|error| CarrierError::InboundHandshake {
            remote,
            stage: "sending identity acknowledgement",
            reason: error.to_string(),
        })?;
    let physical = PhysicalSession::new(local_key, &hello.public_key, &nonce)
        .map_err(|e| CarrierError::Protocol(e.to_string()))?;
    let carrier = if protocol.is_bare_udp() {
        let socket = bare_socket.ok_or_else(|| {
            CarrierError::Protocol("bare UDP endpoint has no shared socket".into())
        })?;
        let local_receive_id = sender_receive_id;
        let receiver = socket.register_receive_id(local_receive_id)?;
        LinkCarrier::BareUdp {
            socket: socket.clone(),
            remote,
            destination_receive_id: hello.receive_id,
            receiver: AsyncMutex::new(receiver),
            local_receive_id,
        }
    } else {
        LinkCarrier::Quic
    };
    let (forward_payloads, forward_receiver) = mpsc::channel(FORWARD_QUEUE_CAPACITY);
    let (capacity_events, _) = broadcast::channel(128);
    Ok(Link {
        peer: peer_name.clone(),
        peer_identity: hello.identity,
        peer_key: hello.public_key,
        instance: next_instance(),
        lifecycle_token: crate::link::LinkToken::default(),
        carrier_healthy: AtomicBool::new(false),
        healthy: AtomicBool::new(false),
        connection: conn,
        carrier,
        receive_id: sender_receive_id,
        bare_mtu: AtomicU64::new(if protocol.is_bare_udp() {
            crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u64
        } else {
            0
        }),
        bare_target_upper: if protocol.is_bare_udp() {
            if protocol.is_fake_tcp() {
                if remote.is_ipv4() { 1448 } else { 1428 }
            } else if remote.is_ipv4() {
                1472
            } else {
                1452
            }
        } else {
            0
        },
        pmtu: Mutex::new(PmtuState {
            confirmed_capacity: if protocol.is_bare_udp() {
                crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u16
            } else {
                0
            },
            safe_capacity: if protocol.is_bare_udp() {
                crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u16
            } else {
                0
            },
            lower_bound: if protocol.is_bare_udp() {
                crate::mtu::INITIAL_BARE_PHYSICAL_SIZE as u16
            } else {
                0
            },
            upper_bound: if protocol.is_bare_udp() {
                if protocol.is_fake_tcp() {
                    if remote.is_ipv4() { 1444 } else { 1424 }
                } else if remote.is_ipv4() {
                    1468
                } else {
                    1448
                }
            } else {
                0
            },
            active: None,
            consecutive_successes: 0,
            consecutive_failures: 0,
            last_confirmed_at: None,
            next_upward_reprobe_at: None,
            capacity_generation: 1,
            next_attempt_id: 0,
        }),
        pmtu_notify: Arc::new(Notify::new()),
        pmtu_cancel: CancellationToken::new(),
        pmtu_started: AtomicBool::new(false),
        capacity_monitor_started: AtomicBool::new(false),
        quic_observed_capacity: AtomicU64::new(0),
        quic_capacity_generation: AtomicU64::new(1),
        capacity_events,
        tx_datagrams: AtomicU64::new(0),
        tx_bytes: AtomicU64::new(0),
        tx_queue_drops: AtomicU64::new(0),
        datagram_wire_oversize: AtomicU64::new(0),
        stream_admission_rejections: AtomicU64::new(0),
        datagram_admission_rejections: AtomicU64::new(0),
        forward_queue_drops: AtomicU64::new(0),
        tx_errors: AtomicU64::new(0),
        pmtu_local_oversize: AtomicU64::new(0),
        pmtu_queue_pressure: AtomicU64::new(0),
        pmtu_ack_timeouts: AtomicU64::new(0),
        pmtu_peer_teardowns: AtomicU64::new(0),
        pmtu_protocol_errors: AtomicU64::new(0),
        rx_datagrams: AtomicU64::new(0),
        rx_bytes: AtomicU64::new(0),
        fec: FecLink::new(
            repair_rate
                .min(hello.repair_rate.unwrap_or(0))
                .min(crate::fec::MAX_RATE_MILLI),
        ),
        fec_ready: AsyncMutex::new(VecDeque::new()),
        fec_tx_repairs: AtomicU64::new(0),
        fec_rx_sources: AtomicU64::new(0),
        fec_rx_repairs: AtomicU64::new(0),
        fec_recovered: AtomicU64::new(0),
        fec_lost: AtomicU64::new(0),
        fec_discarded: AtomicU64::new(0),
        fec_rate_limited: AtomicU64::new(0),
        fec_reordered: AtomicU64::new(0),
        fec_invalid: AtomicU64::new(0),
        fec_feedback_sent: AtomicU64::new(0),
        fec_feedback_retries: AtomicU64::new(0),
        physical,
        priority,
        s0_stream_writers: Semaphore::new(8),
        s1_stream_writers: Semaphore::new(32),
        recovery_stream_writers: Semaphore::new(1),
        topology_inbound_synced: AtomicBool::new(false),
        topology_outbound_acked: AtomicBool::new(false),
        topology_delta_outbox: AsyncMutex::new(TopologyDeltaOutbox::default()),
        last_tx_millis: AtomicU64::new(monotonic_millis()),
        last_rx_millis: AtomicU64::new(monotonic_millis()),
        last_dataplane_warning_second: AtomicU64::new(u64::MAX),
        forward_payloads,
        forward_receiver: AsyncMutex::new(Some(forward_receiver)),
    })
}

pub(super) fn next_receive_id() -> u32 {
    RECEIVE_ID_ALLOCATOR
        .get_or_init(|| Mutex::new(ReceiveIdAllocator::default()))
        .lock()
        .allocate()
        .unwrap_or(1)
}
pub(super) fn release_receive_id(id: u32) {
    RECEIVE_ID_ALLOCATOR
        .get_or_init(|| Mutex::new(ReceiveIdAllocator::default()))
        .lock()
        .release(id);
}
#[derive(Debug)]
struct AcceptAnyCertificate;
impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let _ = (message, cert, dss);
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let _ = (message, cert, dss);
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{carrier::tests::accepting_peers, identity::generate};
    use ed25519_dalek::Signer;
    use quinn::Connection;

    #[tokio::test]
    async fn rejects_a_peer_that_disallows_inbound_connections() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let peers = BTreeMap::from([(
            "client".to_owned(),
            crate::config::Peer {
                accept_connections: Some(false),
                ..crate::test_support::peer(encode_public(&client_key.verifying_key()))
            },
        )]);
        let server_task =
            tokio::spawn(async move { accept(&server, &peers, true, &server_key).await });
        let client = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();

        assert!(
            connect(&client, addr, "server", &server_public, &client_key,)
                .await
                .is_err()
        );
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::Identity(message)) if message == "peer is not allowed to connect"
        ));
    }

    #[tokio::test]
    async fn closed_endpoint_is_reported_as_a_terminal_error() {
        let server_key = generate();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        server.close(0u32.into(), b"test shutdown");

        assert!(matches!(
            accept(&server, &BTreeMap::new(), true, &server_key).await,
            Err(CarrierError::EndpointClosed)
        ));
    }

    #[test]
    fn client_config_wrappers_build() {
        let _ = client_config();
        let _ = client_config_with_link_health(&LinkHealthConfig::default());
    }

    #[test]
    fn accept_any_certificate_answers_all_verifier_callbacks() {
        // DigitallySignedStruct has no public constructor, so only the
        // certificate and scheme-list callbacks are exercised directly here;
        // the TLS 1.3 signature callback runs during every test handshake.
        let verifier = AcceptAnyCertificate;
        let cert = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01]);
        let name = ServerName::try_from("example.com").expect("valid server name");
        assert!(
            verifier
                .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        assert!(
            verifier
                .supported_verify_schemes()
                .contains(&SignatureScheme::ED25519)
        );
    }

    #[tokio::test]
    async fn accept_rejects_an_unknown_peer_identity() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let server_task =
            tokio::spawn(async move { accept(&server, &BTreeMap::new(), true, &server_key).await });
        let client = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(
            connect(&client, addr, "server", &server_public, &client_key,)
                .await
                .is_err()
        );
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::Identity(message)) if message == "unknown peer cannot establish a link"
        ));
    }

    #[tokio::test]
    async fn accept_reports_identity_stream_failures() {
        // A client that finishes the identity stream without a hello fails
        // the accept at the hello decode stage.
        let server_key = generate();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = {
            let server_key = server_key.clone();
            tokio::spawn(async move { accept(&server, &BTreeMap::new(), true, &server_key).await })
        };
        let client = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let connection = client
            .connect_with(client_config(), addr, "tinect")
            .unwrap()
            .await
            .unwrap();
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.finish().unwrap();
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::InboundHandshake {
                stage: "reading identity hello",
                ..
            })
        ));
        connection.close(0u32.into(), b"test shutdown");

        // A client that closes without opening the identity stream fails the
        // accept at the stream stage (or earlier during hello reads).
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let server_task =
            tokio::spawn(async move { accept(&server, &BTreeMap::new(), true, &server_key).await });
        let client = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let connection = client
            .connect_with(client_config(), addr, "tinect")
            .unwrap()
            .await
            .unwrap();
        connection.close(0u32.into(), b"test shutdown");
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::InboundHandshake { .. })
        ));
    }

    #[tokio::test]
    async fn bare_udp_connect_requires_the_shared_socket() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let (server, server_bare) = endpoint_with_options_and_bare(
            CarrierProtocol::Quic,
            "127.0.0.1:0".parse().unwrap(),
            &LinkHealthConfig::default(),
            None,
            None,
            Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task = tokio::spawn(async move {
            accept_with_bare_and_fec(
                &server,
                server_bare.as_ref(),
                CarrierProtocol::Quic,
                &peers,
                false,
                &server_key,
                0,
            )
            .await
            .unwrap()
        });
        let (client, _client_bare) = endpoint_with_options_and_bare(
            CarrierProtocol::Quic,
            "127.0.0.1:0".parse().unwrap(),
            &LinkHealthConfig::default(),
            None,
            None,
            Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
        )
        .unwrap();
        // The bare carrier cannot operate without the endpoint's shared socket.
        assert!(matches!(
            connect_with_link_health_and_bare(
                &client,
                None,
                addr,
                CarrierProtocol::Quic,
                "server",
                &server_public,
                &client_key,
                &LinkHealthConfig::default(),)
            .await,
            Err(CarrierError::Protocol(message)) if message == "bare UDP endpoint has no shared socket"
        ));
        let accepted = server_task.await.unwrap();
        accepted.close("test shutdown");
    }

    #[tokio::test]
    async fn bare_udp_accept_requires_the_shared_socket() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let (server, _server_bare) = endpoint_with_options_and_bare(
            CarrierProtocol::Quic,
            "127.0.0.1:0".parse().unwrap(),
            &LinkHealthConfig::default(),
            None,
            None,
            Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task = tokio::spawn(async move {
            accept_with_bare_and_fec(
                &server,
                None,
                CarrierProtocol::Quic,
                &peers,
                false,
                &server_key,
                0,
            )
            .await
        });
        let (client, client_bare) = endpoint_with_options_and_bare(
            CarrierProtocol::Quic,
            "127.0.0.1:0".parse().unwrap(),
            &LinkHealthConfig::default(),
            None,
            None,
            Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
        )
        .unwrap();
        // The client may or may not observe the completed handshake: the
        // accept side drops the connection as soon as the missing shared
        // socket turns the authenticated Link into an error.
        let result = connect_with_link_health_and_bare(
            &client,
            client_bare.as_ref(),
            addr,
            CarrierProtocol::Quic,
            "server",
            &server_public,
            &client_key,
            &LinkHealthConfig::default(),
        )
        .await;
        if let Ok(link) = result {
            link.close("test shutdown");
        }
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::Protocol(message)) if message == "bare UDP endpoint has no shared socket"
        ));
    }

    /// Drive the identity exchange from a raw QUIC client so the accept side
    /// can be fed crafted hellos.
    async fn write_raw_hello(addr: SocketAddr, hello: &[u8]) -> (Endpoint, Connection) {
        let client = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let connection = client
            .connect_with(client_config(), addr, "tinect")
            .unwrap()
            .await
            .unwrap();
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        write_bytes(&mut send, hello).await.unwrap();
        (client, connection)
    }

    #[tokio::test]
    async fn accept_rejects_a_hello_with_mismatched_identity() {
        let client_key = generate();
        let server_key = generate();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(async move { accept(&server, &peers, true, &server_key).await });
        let nonce = [5; 32];
        // The hello is validly signed over a foreign identity, so only the
        // identity binding fails.
        let mut hello =
            HandshakeFrame::sign(&client_key, &nonce, 7, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        hello.identity = NodeId::of(&generate().verifying_key());
        hello.signature = client_key.sign(&hello.transcript(&nonce));
        let (_endpoint, connection) =
            write_raw_hello(addr, &hello.encode_hello(&nonce).unwrap()).await;
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::Identity(message)) if message == "peer identity does not match public key"
        ));
        connection.close(0u32.into(), b"test shutdown");
    }

    #[tokio::test]
    async fn accept_rejects_a_hello_with_an_invalid_signature() {
        let client_key = generate();
        let server_key = generate();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(async move { accept(&server, &peers, true, &server_key).await });
        // The signature covers a different nonce than the hello carries.
        let hello =
            HandshakeFrame::sign(&client_key, &[9; 32], 7, CAP_RELIABLE_TOPOLOGY_STREAM, None);
        let (_endpoint, connection) =
            write_raw_hello(addr, &hello.encode_hello(&[6; 32]).unwrap()).await;
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::Identity(_))
        ));
        connection.close(0u32.into(), b"test shutdown");
    }

    #[tokio::test]
    async fn accept_rejects_a_hello_without_reliable_topology_support() {
        let client_key = generate();
        let server_key = generate();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(async move { accept(&server, &peers, true, &server_key).await });
        let nonce = [7; 32];
        // The signature is valid for the (capability-free) hello, so the
        // rejection comes from the capability check itself.
        let hello = HandshakeFrame::sign(&client_key, &nonce, 7, 0, None);
        let (_endpoint, connection) =
            write_raw_hello(addr, &hello.encode_hello(&nonce).unwrap()).await;
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::Protocol(message)) if message == "peer does not support reliable topology stream"
        ));
        connection.close(0u32.into(), b"test shutdown");
    }

    #[tokio::test]
    async fn connect_rejects_an_ack_without_reliable_topology_support() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        let server_task = {
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let connection = server.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                let hello_bytes = read_bytes(&mut recv, usize::from(u16::MAX)).await.unwrap();
                let (_, nonce) = HandshakeFrame::decode_hello(&hello_bytes).unwrap();
                let ack = HandshakeFrame::sign(&server_key, &nonce, 9, 0, None);
                write_bytes(&mut send, &ack.encode_ack().unwrap())
                    .await
                    .unwrap();
                // Keep the connection alive until the client has read the
                // ack and rejected it; an immediate drop would race the ack
                // delivery with the connection close.
                let _ = tokio::time::timeout(Duration::from_secs(2), connection.closed()).await;
            })
        };
        let client = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(matches!(
            connect(&client, addr, "server", &server_public, &client_key).await,
            Err(CarrierError::Protocol(message)) if message == "peer does not support reliable topology stream"
        ));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn connect_reports_connection_failures() {
        let client_key = generate();
        let client = endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        // Connecting from a closed endpoint fails instead of producing a
        // half-initialized Link.
        client.close(0u32.into(), b"test shutdown");
        let result = connect(
            &client,
            "127.0.0.1:9".parse().unwrap(),
            "server",
            &generate().verifying_key(),
            &client_key,
        )
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn receive_ids_are_nonzero_unique_and_reusable() {
        let mut ids = ReceiveIdAllocator::default();
        let first = ids.allocate().unwrap();
        let second = ids.allocate().unwrap();
        assert_ne!(first, 0);
        assert_ne!(first, second);
        ids.release(first);
        let reused = ids.allocate().unwrap();
        assert_ne!(reused, second);
    }
}
