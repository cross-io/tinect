//! Fixtures shared by the crate's unit tests.

#[cfg(target_os = "linux")]
mod netns;

use crate::{
    carrier::{self, BareEndpoint, Link},
    config::{CarrierProtocol, Config, LinkHealthConfig, Peer, TunConfig},
    control::ControlMessage,
    identity::{self, NodeDirectory, NodeId},
    link::{LinkError, LinkFuture, LinkHandle},
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// The identity directory a daemon builds for `config` at startup. A config
/// without a loadable key gets a stand-in local key derived from its id.
pub(crate) fn directory(config: &Config) -> Arc<NodeDirectory> {
    let local = config
        .load_identity()
        .map_or_else(|_| verifying_key(&config.id), |key| key.verifying_key());
    Arc::new(config.node_directory(&local))
}

/// A minimal valid configuration: node `a` with a TUN and no peers.
pub(crate) fn minimal_config() -> Config {
    Config {
        id: "a".into(),
        accept_connections: true,
        allow_transit: true,
        identity_key: None,
        identity_key_path: Some("unused".into()),
        listen: "quic://127.0.0.1:1".into(),
        fake_tcp_reset_key: Default::default(),
        fwmark: None,
        managed_routes: true,
        carrier_interface: None,
        dns_servers: Default::default(),
        fake_ip: None,
        route_sets: Default::default(),
        nft_healthy_set: None,
        direct: None,
        post_up: None,
        pre_down: None,
        tun: TunConfig {
            enabled: true,
            name: "tinea".into(),
            addresses: vec!["10.64.0.1/32".parse().unwrap()],
            mtu: 1280,
            clamp_mss: true,
        },
        runtime: Default::default(),
        link_health: Default::default(),
        path_migration: Default::default(),
        peers: Default::default(),
        connect_to: Default::default(),
        repair_rate: 0.0,
        path_policies: Default::default(),
        allowed_routes: Default::default(),
        allowed_local_ports: Default::default(),
    }
}

/// A peer with `public_key` and every optional setting omitted.
pub(crate) fn peer(public_key: impl Into<String>) -> Peer {
    Peer {
        public_key: public_key.into(),
        endpoints: Vec::new(),
        upstream_dns: None,
        accept_connections: None,
        allow_transit: None,
        allow_relay: None,
        bind_addresses: Vec::new(),
        routes: Vec::new(),
        paths: Vec::new(),
    }
}

/// A deterministic public key named by a test label.
pub(crate) fn verifying_key(label: &str) -> VerifyingKey {
    use sha2::{Digest, Sha256};
    SigningKey::from_bytes(&Sha256::digest(label.as_bytes()).into()).verifying_key()
}

/// The node identity of [`verifying_key`]`(label)`.
pub(crate) fn node(label: &str) -> NodeId {
    NodeId::of(&verifying_key(label))
}

/// Decodes a lowercase hex test vector.
pub(crate) fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "hex test vector has an odd length");
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex test vector"))
        .collect()
}

/// Polls `condition` until it holds, panicking once `timeout` elapses.
pub(crate) async fn wait_until<F, Fut>(mut condition: F, timeout: Duration, description: &str)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    while !condition().await {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Enters a private network namespace for a privileged test. Returns `None`,
/// meaning the test should be skipped, unless it runs as root with
/// `TINECT_RUN_NETFILTER_TESTS` set.
#[cfg(target_os = "linux")]
pub(crate) fn privileged_network_namespace() -> Option<netns::NetworkNamespace> {
    (crate::platform::effective_uid() == 0
        && std::env::var_os("TINECT_RUN_NETFILTER_TESTS").is_some())
    .then(netns::NetworkNamespace::enter)
}

/// A scriptable in-memory [`LinkHandle`].
///
/// Sends succeed unless outcomes were scripted, which are consumed in order.
/// Accepted forward frames and every attempted control message are recorded.
pub(crate) struct TestLink {
    peer: String,
    identity: NodeId,
    instance: u64,
    healthy: AtomicBool,
    forward_outcomes: Mutex<VecDeque<Result<(), LinkError>>>,
    control_outcomes: Mutex<VecDeque<Result<(), LinkError>>>,
    forwarded: Mutex<Vec<Vec<u8>>>,
    controls: Mutex<Vec<ControlMessage>>,
}

impl TestLink {
    pub(crate) fn new(peer: impl Into<String>, identity: NodeId, instance: u64) -> Self {
        Self {
            peer: peer.into(),
            identity,
            instance,
            healthy: AtomicBool::new(true),
            forward_outcomes: Mutex::default(),
            control_outcomes: Mutex::default(),
            forwarded: Mutex::default(),
            controls: Mutex::default(),
        }
    }

    pub(crate) fn with_forward_outcomes(
        self,
        outcomes: impl IntoIterator<Item = Result<(), LinkError>>,
    ) -> Self {
        Self {
            forward_outcomes: Mutex::new(outcomes.into_iter().collect()),
            ..self
        }
    }

    pub(crate) fn with_control_outcomes(
        self,
        outcomes: impl IntoIterator<Item = Result<(), LinkError>>,
    ) -> Self {
        Self {
            control_outcomes: Mutex::new(outcomes.into_iter().collect()),
            ..self
        }
    }

    /// Frames accepted by `send_forward`, in order.
    pub(crate) fn forwarded(&self) -> Vec<Vec<u8>> {
        self.forwarded.lock().clone()
    }

    /// Every message passed to `send_control`, including failed sends.
    pub(crate) fn controls(&self) -> Vec<ControlMessage> {
        self.controls.lock().clone()
    }
}

impl LinkHandle for TestLink {
    fn peer_name(&self) -> &str {
        &self.peer
    }

    fn peer_identity(&self) -> NodeId {
        self.identity
    }

    fn instance(&self) -> u64 {
        self.instance
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    fn set_healthy(&self, healthy: bool) {
        self.healthy.store(healthy, Ordering::Release);
    }

    fn should_log_dataplane_warning(&self) -> bool {
        true
    }

    fn is_closed(&self) -> bool {
        false
    }

    fn send_forward(&self, frame: &[u8]) -> Result<(), LinkError> {
        let outcome = self.forward_outcomes.lock().pop_front().unwrap_or(Ok(()));
        if outcome.is_ok() {
            self.forwarded.lock().push(frame.to_vec());
        }
        outcome
    }

    fn send_control<'a>(&'a self, message: &'a ControlMessage) -> LinkFuture<'a> {
        self.controls.lock().push(message.clone());
        let outcome = self.control_outcomes.lock().pop_front().unwrap_or(Ok(()));
        Box::pin(async move { outcome })
    }
}

/// Parameters of a live loopback [`LinkPair`]. The default is a QUIC pair
/// with bare carriers and no FEC between fresh identities named `client` and
/// `server`.
pub(crate) struct LinkPairSpec {
    pub(crate) protocol: CarrierProtocol,
    pub(crate) repair_rate: u16,
    pub(crate) client_name: &'static str,
    pub(crate) client_key: SigningKey,
    pub(crate) server_name: &'static str,
    pub(crate) server_key: SigningKey,
}

impl Default for LinkPairSpec {
    fn default() -> Self {
        Self {
            protocol: CarrierProtocol::Quic,
            repair_rate: 0,
            client_name: "client",
            client_key: identity::generate(),
            server_name: "server",
            server_key: identity::generate(),
        }
    }
}

/// An authenticated loopback Link pair: `client_link` dialed `server_link`,
/// and each Link names its peer after the other side of the spec.
pub(crate) struct LinkPair {
    pub(crate) client_link: Arc<Link>,
    pub(crate) server_link: Arc<Link>,
    pub(crate) client_key: SigningKey,
    pub(crate) server_key: SigningKey,
    pub(crate) client_endpoint: quinn::Endpoint,
    pub(crate) server_endpoint: quinn::Endpoint,
    /// The client's shared bare socket; `None` for full-QUIC pairs.
    pub(crate) client_bare: Option<Arc<BareEndpoint>>,
}

impl LinkPairSpec {
    pub(crate) async fn connect(self) -> LinkPair {
        crate::circuit::backdate_monotonic_epoch();
        let health = LinkHealthConfig::default();
        let endpoint = || {
            carrier::endpoint_with_options_and_bare(
                self.protocol,
                "127.0.0.1:0".parse().unwrap(),
                &health,
                None,
                None,
                Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
            )
            .unwrap()
        };
        let (server_endpoint, server_bare) = endpoint();
        let (client_endpoint, client_bare) = endpoint();
        let server_address = server_endpoint.local_addr().unwrap();
        let server_public = self.server_key.verifying_key();
        let client = Peer {
            accept_connections: Some(true),
            ..peer(identity::encode_public(&self.client_key.verifying_key()))
        };
        let peers = BTreeMap::from([(self.client_name.to_owned(), client)]);
        let accept = carrier::accept_with_bare_and_fec(
            &server_endpoint,
            server_bare.as_ref(),
            self.protocol,
            &peers,
            false,
            &self.server_key,
            self.repair_rate,
        );
        let connect = carrier::connect_with_link_health_and_bare_and_fec(
            &client_endpoint,
            client_bare.as_ref(),
            server_address,
            self.protocol,
            self.server_name,
            &server_public,
            &self.client_key,
            &health,
            self.repair_rate,
        );
        let (server_link, client_link) = tokio::join!(accept, connect);
        LinkPair {
            client_link: Arc::new(client_link.unwrap()),
            server_link: Arc::new(server_link.unwrap()),
            client_key: self.client_key,
            server_key: self.server_key,
            client_endpoint,
            server_endpoint,
            client_bare,
        }
    }
}

/// A default [`LinkPairSpec`] pair.
pub(crate) async fn link_pair() -> LinkPair {
    LinkPairSpec::default().connect().await
}
