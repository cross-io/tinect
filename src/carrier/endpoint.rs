//! The carrier endpoint: one bound underlay socket shared by Quinn and the
//! bare Physical carrier, and the only way to establish a [`Link`].

use super::{
    BareEndpoint, CarrierError, Link, LinkCarrier, handshake,
    underlay::{self, UnderlayOptions},
};
use crate::config::{CarrierProtocol, LinkHealthConfig, Peer};
use ed25519_dalek::{SigningKey, VerifyingKey};
use quinn::{ClientConfig, Endpoint, ServerConfig, crypto::rustls::QuicClientConfig};
use rcgen::generate_simple_self_signed;
use rustls::{
    DigitallySignedStruct, Error as RustlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Once},
    time::Duration,
};

/// A bound carrier endpoint. Quinn and the bare Physical carrier share its
/// underlay socket, so a Link's QUIC control streams and its bare frames
/// always leave through the same local address.
pub struct LinkEndpoint {
    protocol: CarrierProtocol,
    health: LinkHealthConfig,
    quic: Endpoint,
    bare: Arc<BareEndpoint>,
}

impl LinkEndpoint {
    pub fn bind(
        protocol: CarrierProtocol,
        bind: SocketAddr,
        health: &LinkHealthConfig,
        underlay: &UnderlayOptions,
    ) -> Result<Self, CarrierError> {
        install_crypto_provider();
        let cert = generate_simple_self_signed(vec!["tinect".into()])
            .map_err(|e| CarrierError::Certificate(e.to_string()))?;
        let chain = vec![cert.cert.der().clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
        let mut server = ServerConfig::with_single_cert(chain, key)
            .map_err(|e| CarrierError::Certificate(e.to_string()))?;
        server.transport_config(Arc::new(transport_config(health, protocol, bind.is_ipv4())));
        let (quic, bare) = underlay::open_endpoint(protocol, bind, server, underlay)?;
        Ok(Self {
            protocol,
            health: health.clone(),
            quic,
            bare,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.quic.local_addr()
    }

    /// Dial `remote` and authenticate it as `peer`, whose key is pinned by
    /// configuration. A zero `repair_rate` disables FEC for this Link.
    pub async fn connect(
        &self,
        remote: SocketAddr,
        peer: &str,
        peer_key: &VerifyingKey,
        local_key: &SigningKey,
        repair_rate: u16,
    ) -> Result<Link, CarrierError> {
        let connection = self
            .quic
            .connect_with(
                client_config(&self.health, self.protocol, remote.is_ipv4()),
                remote,
                "tinect",
            )?
            .await?;
        let handshake = handshake::initiate(&connection, local_key, peer_key, repair_rate).await?;
        self.establish(peer.into(), remote, connection, handshake)
    }

    /// Accept the next inbound connection and authenticate it as one of
    /// `peers`.
    pub async fn accept(
        &self,
        peers: &BTreeMap<String, Peer>,
        accept_connections: bool,
        local_key: &SigningKey,
        repair_rate: u16,
    ) -> Result<Link, CarrierError> {
        let incoming = self
            .quic
            .accept()
            .await
            .ok_or(CarrierError::EndpointClosed)?;
        let remote = incoming.remote_address();
        let connection = incoming
            .await
            .map_err(|error| CarrierError::InboundHandshake {
                remote,
                stage: "QUIC transport handshake",
                reason: error.to_string(),
            })?;
        let (peer, handshake) = handshake::respond(
            &connection,
            peers,
            accept_connections,
            local_key,
            repair_rate,
        )
        .await?;
        self.establish(peer, remote, connection, handshake)
    }

    fn establish(
        &self,
        peer: String,
        remote: SocketAddr,
        connection: quinn::Connection,
        handshake: handshake::Handshake,
    ) -> Result<Link, CarrierError> {
        let carrier = if self.protocol.is_bare_udp() {
            LinkCarrier::bare(
                self.bare.clone(),
                remote,
                &handshake,
                crate::mtu::max_quic_path_payload_size(
                    self.protocol.is_fake_tcp(),
                    remote.is_ipv4(),
                ) as u16,
            )?
        } else {
            LinkCarrier::Quic {
                capacity: Default::default(),
            }
        };
        Ok(Link::new(peer, connection, carrier, handshake))
    }

    #[cfg(test)]
    pub(crate) fn bare(&self) -> &Arc<BareEndpoint> {
        &self.bare
    }

    #[cfg(test)]
    pub(crate) fn close(&self, error_code: quinn::VarInt, reason: &[u8]) {
        self.quic.close(error_code, reason);
    }

    #[cfg(test)]
    pub(super) fn quic(&self) -> &Endpoint {
        &self.quic
    }
}

pub(super) fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn client_config(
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
    use crate::{
        carrier::{
            handshake::{CAP_RELIABLE_TOPOLOGY_STREAM, HandshakeFrame},
            read_bytes,
            tests::accepting_peers,
            write_bytes,
        },
        identity::{NodeId, encode_public, generate},
        test_support::loopback_endpoint,
    };
    use ed25519_dalek::Signer;
    use quinn::Connection;

    fn endpoint() -> LinkEndpoint {
        loopback_endpoint(CarrierProtocol::Quic)
    }

    /// Open a bare QUIC connection that skips the identity exchange.
    async fn raw_connect(addr: SocketAddr) -> (LinkEndpoint, Connection) {
        let client = endpoint();
        let config = client_config(&LinkHealthConfig::default(), CarrierProtocol::Quic, true);
        let connection = client
            .quic()
            .connect_with(config, addr, "tinect")
            .unwrap()
            .await
            .unwrap();
        (client, connection)
    }

    #[tokio::test]
    async fn rejects_a_peer_that_disallows_inbound_connections() {
        let client_key = generate();
        let server_key = generate();
        let server_public = server_key.verifying_key();
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let peers = BTreeMap::from([(
            "client".to_owned(),
            crate::config::Peer {
                accept_connections: Some(false),
                ..crate::test_support::peer(encode_public(&client_key.verifying_key()))
            },
        )]);
        let server_task =
            tokio::spawn(async move { server.accept(&peers, true, &server_key, 0).await });
        let client = endpoint();

        assert!(
            client
                .connect(addr, "server", &server_public, &client_key, 0)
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
        let server = endpoint();
        server.close(0u32.into(), b"test shutdown");

        assert!(matches!(
            server.accept(&BTreeMap::new(), true, &server_key, 0).await,
            Err(CarrierError::EndpointClosed)
        ));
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
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let server_task =
            tokio::spawn(
                async move { server.accept(&BTreeMap::new(), true, &server_key, 0).await },
            );
        let client = endpoint();
        assert!(
            client
                .connect(addr, "server", &server_public, &client_key, 0)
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
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let server_task = {
            let server_key = server_key.clone();
            tokio::spawn(async move { server.accept(&BTreeMap::new(), true, &server_key, 0).await })
        };
        let (_client, connection) = raw_connect(addr).await;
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
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let server_task =
            tokio::spawn(
                async move { server.accept(&BTreeMap::new(), true, &server_key, 0).await },
            );
        let (_client, connection) = raw_connect(addr).await;
        connection.close(0u32.into(), b"test shutdown");
        assert!(matches!(
            server_task.await.unwrap(),
            Err(CarrierError::InboundHandshake { .. })
        ));
    }

    /// Drive the identity exchange from a raw QUIC client so the accept side
    /// can be fed crafted hellos.
    async fn write_raw_hello(addr: SocketAddr, hello: &[u8]) -> (LinkEndpoint, Connection) {
        let (client, connection) = raw_connect(addr).await;
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        write_bytes(&mut send, hello).await.unwrap();
        (client, connection)
    }

    #[tokio::test]
    async fn accept_rejects_a_hello_with_mismatched_identity() {
        let client_key = generate();
        let server_key = generate();
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(async move { server.accept(&peers, true, &server_key, 0).await });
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
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(async move { server.accept(&peers, true, &server_key, 0).await });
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
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let peers = accepting_peers("client", &client_key);
        let server_task =
            tokio::spawn(async move { server.accept(&peers, true, &server_key, 0).await });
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
        let server = endpoint();
        let addr = server.local_addr().unwrap();
        let server_task = {
            let server_key = server_key.clone();
            tokio::spawn(async move {
                let connection = server.quic().accept().await.unwrap().await.unwrap();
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
        let client = endpoint();
        assert!(matches!(
            client.connect(addr, "server", &server_public, &client_key, 0).await,
            Err(CarrierError::Protocol(message)) if message == "peer does not support reliable topology stream"
        ));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn connect_reports_connection_failures() {
        let client_key = generate();
        let client = endpoint();
        // Connecting from a closed endpoint fails instead of producing a
        // half-initialized Link.
        client.close(0u32.into(), b"test shutdown");
        let result = client
            .connect(
                "127.0.0.1:9".parse().unwrap(),
                "server",
                &generate().verifying_key(),
                &client_key,
                0,
            )
            .await;
        assert!(result.is_err());
    }
}
