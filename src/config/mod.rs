use crate::{
    identity::{self, NodeDirectory, NodeId},
    policy::Protocol,
    route_sets::{RouteSetRegistry, SetId, SiteSet},
    secret::Secret,
};
use ed25519_dalek::VerifyingKey;
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    env, fs,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
};
use thiserror::Error;

mod direct;
mod endpoint;
mod fake_ip;
mod raw;
mod route;
mod validate;

pub use direct::DirectConfig;
pub use endpoint::{CarrierEndpoint, CarrierProtocol, ListenEndpoint};
pub use fake_ip::{DnsServer, FakeIpConfig};
pub use route::{OverridePriority, PeerRoute, RouteOverride, RouteSelector, SelectorSource};

/// Default shared key for fake-TCP RST authentication. Operators should set a
/// distinct private value when fake-TCP RST teardown is enabled across an
/// untrusted path.
pub const DEFAULT_FAKE_TCP_RESET_KEY: &str = "ihciah/tinect";
/// Environment variable containing a Base64 Ed25519 private key.
pub const IDENTITY_KEY_ENV: &str = "IDENTITY_KEY";

/// A parsed, validated node configuration. [`Config::parse`] is the only path
/// from YAML to this type: every carrier URL, public key, nft target and route
/// selector it holds was parsed exactly once, at load.
#[derive(Debug, Clone)]
pub struct Config {
    pub id: String,
    /// Default inbound-link and transit permissions for configured peers.
    pub accept_connections: bool,
    pub allow_transit: bool,
    /// Optional Base64 Ed25519 secret embedded in the configuration. The
    /// `IDENTITY_KEY` environment variable takes precedence when present.
    pub identity_key: Option<Secret>,
    /// Path to a file containing the Base64 Ed25519 secret.
    pub identity_key_path: Option<String>,
    /// Local carrier listener. `quic://` uses the bare-UDP physical carrier;
    /// `quicfull://` keeps physical traffic in QUIC DATAGRAMs. The
    /// `*-faketcp` forms are Linux-only. `None` (an omitted `listen`) derives
    /// the carrier and a wildcard bind from the first `connect_to` endpoint.
    pub listen: Option<ListenEndpoint>,
    /// fake-TCP RST authentication: omit for the compatibility default key,
    /// set `false` to ignore all RST, or set a non-empty string as the shared
    /// per-deployment key. This applies only to `*-faketcp` carriers.
    pub fake_tcp_reset_key: FakeTcpResetKey,
    pub fwmark: Option<u32>,
    pub managed_routes: bool,
    pub carrier_interface: Option<String>,
    /// Literal upstream DNS servers used for configured hostnames. An omitted
    /// port defaults to 53; an empty list uses the system resolver directly.
    pub dns_servers: Vec<DnsServer>,
    /// Optional source-side FakeIP DNS and address-translation service.
    pub fake_ip: Option<FakeIpConfig>,
    /// Every site set a route selector references, loaded once.
    pub route_sets: Arc<RouteSetRegistry>,
    /// Linux-only healthy-route nft sets and their cleanup policy.
    pub nft_healthy_set: Option<NftHealthySetTargets>,
    /// Optional local TUN reinjection fallback. Linux is required because the
    /// reinjected packet is normally classified by the local nft policy.
    pub direct: Option<DirectConfig>,
    /// Optional trusted shell commands executed after TUN and Tinect-managed
    /// networking have been configured. `TINECT_TUN` contains the TUN name.
    pub post_up: Option<LifecycleCommands>,
    /// Optional trusted shell commands executed before TUN and Tinect-managed
    /// networking are removed.
    pub pre_down: Option<LifecycleCommands>,
    pub tun: TunConfig,
    pub runtime: RuntimeConfig,
    /// QUIC Link liveness and persistent reconnection behaviour.
    pub link_health: LinkHealthConfig,
    /// Bounded migration back to the first ready configured/topology path.
    pub path_migration: PathMigrationConfig,
    pub peers: BTreeMap<String, Peer>,
    /// Peers this node should proactively dial. Peer endpoint addresses remain
    /// address metadata; they do not themselves opt a peer into dialing.
    pub connect_to: Vec<ConnectTarget>,
    /// Maximum number of repair datagrams per source datagram accepted from a
    /// peer. The active side's per-target value is negotiated independently.
    pub repair_rate: f64,
    /// Optional constraints for automatic paths. Every destination without an
    /// explicit `paths` entry is automatically searched, even when it has no
    /// constraint here.
    pub path_policies: BTreeMap<String, crate::topology::PathConstraint>,
    pub allowed_routes: Vec<AllowedRoute>,
    pub allowed_local_ports: Vec<AllowedLocalPort>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ConnectTarget {
    Peer(String),
    Configured(ConnectTargetConfig),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectTargetConfig {
    pub peer: String,
    #[serde(default)]
    pub repair_rate: f64,
}

impl ConnectTarget {
    pub fn peer_name(&self) -> &str {
        match self {
            Self::Peer(peer) => peer,
            Self::Configured(config) => &config.peer,
        }
    }

    pub fn repair_rate(&self) -> f64 {
        match self {
            Self::Peer(_) => 0.0,
            Self::Configured(config) => config.repair_rate,
        }
    }

    pub fn repair_rate_milli(&self) -> u16 {
        repair_rate_milli(self.repair_rate())
    }
}

impl From<String> for ConnectTarget {
    fn from(peer: String) -> Self {
        Self::Peer(peer)
    }
}

impl From<&str> for ConnectTarget {
    fn from(peer: &str) -> Self {
        Self::Peer(peer.into())
    }
}

pub fn repair_rate_milli(rate: f64) -> u16 {
    (rate.clamp(0.0, crate::fec::MAX_RATE) * 1_000.0).round() as u16
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftHealthySetTarget {
    pub table: String,
    pub name: String,
}

/// The `nft_healthy_set` section as written; [`NftHealthySetConfig::targets`]
/// parses it.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NftHealthySetConfig {
    /// Base name used to derive the per-family set names.
    pub prefix: Option<String>,
    /// Explicit IPv4 healthy-route set, in `<inet-table>:<set>` form.
    pub v4: Option<String>,
    /// Explicit IPv6 healthy-route set, in `<inet-table>:<set>` form.
    pub v6: Option<String>,
    /// Delete configured sets when the daemon exits.
    pub destroy_set: bool,
    /// Delete configured tables when the daemon exits.
    pub destroy_table: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NftHealthySetTargets {
    pub v4: Option<NftHealthySetTarget>,
    pub v6: Option<NftHealthySetTarget>,
    pub destroy_set: bool,
    pub destroy_table: bool,
}

fn parse_nft_target(value: &str, field: &str) -> Result<NftHealthySetTarget, ConfigError> {
    if value.is_empty() || value.bytes().filter(|byte| *byte == b':').count() != 1 {
        return Err(ConfigError::Invalid(format!(
            "{field} must use exactly one non-empty <table>:<set> value"
        )));
    }
    let (table, name) = value.split_once(':').expect("validated separator count");
    for (label, identifier) in [("table", table), ("set", name)] {
        if identifier.len() > 255
            || identifier.is_empty()
            || !identifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || !identifier
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        {
            return Err(ConfigError::Invalid(format!(
                "{field} {label} is not a valid nft identifier"
            )));
        }
    }
    Ok(NftHealthySetTarget {
        table: table.into(),
        name: name.into(),
    })
}

impl NftHealthySetConfig {
    pub fn targets(&self) -> Result<NftHealthySetTargets, ConfigError> {
        let parse = |value: &Option<String>, field| {
            value
                .as_deref()
                .map(|value| parse_nft_target(value, field))
                .transpose()
        };
        let prefix = parse(&self.prefix, "nft_healthy_set.prefix")?;
        let explicit_v4 = parse(&self.v4, "nft_healthy_set.v4")?;
        let explicit_v6 = parse(&self.v6, "nft_healthy_set.v6")?;
        let derived = |family: &str| {
            prefix.as_ref().map(|target| NftHealthySetTarget {
                table: target.table.clone(),
                name: format!("{}_{family}", target.name),
            })
        };
        let v4 = explicit_v4.or_else(|| derived("v4"));
        let v6 = explicit_v6.or_else(|| derived("v6"));
        for (family, target) in [("v4", v4.as_ref()), ("v6", v6.as_ref())] {
            if let Some(target) = target {
                let value = format!("{}:{}", target.table, target.name);
                parse_nft_target(&value, &format!("derived {family} nft set"))?;
            }
        }
        if v4.as_ref() == v6.as_ref() && v4.is_some() {
            return Err(ConfigError::Invalid(
                "nft healthy IPv4 and IPv6 sets must have different table:name identities".into(),
            ));
        }
        Ok(NftHealthySetTargets {
            v4,
            v6,
            destroy_set: self.destroy_set,
            destroy_table: self.destroy_table,
        })
    }
}

/// Configuration for fake-TCP RST authentication.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum FakeTcpResetKey {
    Disabled(bool),
    Key(Secret),
}

impl Default for FakeTcpResetKey {
    fn default() -> Self {
        Self::Key(DEFAULT_FAKE_TCP_RESET_KEY.into())
    }
}

impl FakeTcpResetKey {
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Disabled(_) => None,
            Self::Key(key) => Some(key.expose().as_bytes()),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct LifecycleCommands(pub Vec<String>);

impl LifecycleCommands {
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

impl From<Vec<String>> for LifecycleCommands {
    fn from(commands: Vec<String>) -> Self {
        Self(commands)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeConfig {
    /// Unix-domain status socket. Defaults to `/run/tinect/<node id>.sock`.
    pub status_socket: Option<String>,
    /// Optional local HTTP listener exposing Prometheus text metrics.
    pub metrics_listen: Option<SocketAddr>,
    /// Number of decrypted inner IP packets retained for `tinect pcap`.
    /// Disabled by default because capture contains sensitive traffic.
    pub pcap_buffer_packets: usize,
    /// Maximum time spent waiting for managed daemon tasks during shutdown.
    pub shutdown_timeout_secs: u64,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            status_socket: None,
            metrics_listen: None,
            pcap_buffer_packets: 0,
            shutdown_timeout_secs: 10,
        }
    }
}

/// Transport-level liveness values shared by inbound and outbound QUIC Links.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct LinkHealthConfig {
    /// Emit QUIC keepalive traffic at this interval.
    pub keepalive_secs: u64,
    /// Reclaim a QUIC session that receives no peer traffic for this period.
    pub idle_timeout_secs: u64,
    /// Delay before the deterministic connector retries a failed peer.
    pub reconnect_interval_secs: u64,
}

impl Default for LinkHealthConfig {
    fn default() -> Self {
        Self {
            keepalive_secs: 10,
            idle_timeout_secs: 35,
            reconnect_interval_secs: 2,
        }
    }
}

/// Lifecycle bounds for preferred-path migration. These values deliberately
/// apply locally; they do not alter the circuit wire format.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PathMigrationConfig {
    pub readiness_stability_secs: u64,
    pub deadline_secs: u64,
    pub drain_timeout_secs: u64,
}

impl Default for PathMigrationConfig {
    fn default() -> Self {
        Self {
            readiness_stability_secs: 1,
            deadline_secs: 5,
            drain_timeout_secs: 1,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunConfig {
    /// Whether this node owns a local Layer-3 TUN device.  Relays that only
    /// forward encrypted circuits can disable it explicitly.
    pub enabled: bool,
    pub name: String,
    pub addresses: Vec<IpNet>,
    pub mtu: u16,
    /// Whether outbound TCP SYN packets have their MSS limited to the active
    /// overlay path MTU. This avoids depending on ICMP PTB delivery.
    pub clamp_mss: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            name: String::new(),
            addresses: Vec::new(),
            mtu: 1280,
            clamp_mss: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub public_key: VerifyingKey,
    pub endpoints: Vec<CarrierEndpoint>,
    /// Optional FakeIP DNS upstreams used when this peer is the resolving
    /// exit. Omission inherits `fake_ip.upstream_dns`.
    pub upstream_dns: Option<Vec<DnsServer>>,
    /// Whether this peer may establish an inbound QUIC Link to this node.
    /// When omitted, top-level `accept_connections` applies.
    pub accept_connections: Option<bool>,
    /// Whether circuits sourced by this peer may transit this node.
    /// When omitted, top-level `allow_transit` applies.
    pub allow_transit: Option<bool>,
    /// Whether arbitrary traffic arriving from this peer may be relayed.
    /// This is deliberately separate from `allow_transit`, which authorizes
    /// the signed circuit OPEN request. Unknown peers never receive this
    /// permission.
    pub allow_relay: Option<bool>,
    /// Inner source ranges that this peer is allowed to originate when a
    /// receiver has source-address binding enabled for those ranges.
    pub bind_addresses: Vec<IpNet>,
    pub routes: Vec<PeerRoute>,
    /// Ordered manual paths to this peer. The first path has the highest
    /// priority. Path-local route overrides remain local to this node.
    pub paths: Vec<ConfiguredPath>,
}

impl Peer {
    pub fn accepts_connections(&self, node_default: bool) -> bool {
        self.accept_connections.unwrap_or(node_default)
    }

    pub fn allows_transit(&self, node_default: bool) -> bool {
        self.allow_transit.unwrap_or(node_default)
    }

    pub fn allows_relay(&self) -> bool {
        self.allow_relay.unwrap_or(false)
    }
}

#[derive(Debug, Clone)]
pub struct ConfiguredPath {
    pub path: Vec<String>,
    pub override_routes: Vec<RouteOverride>,
    /// Optional path-local FakeIP DNS upstream override. Omission inherits
    /// the destination peer value and then the global FakeIP value.
    pub override_upstream_dns: Option<Vec<DnsServer>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedRoute {
    pub allow: Vec<IpNet>,
    #[serde(default)]
    pub deny: Vec<IpNet>,
    #[serde(default)]
    pub r#for: RouteSourceSelector,
}

/// Destination transport policy for traffic delivered to this node.  Address
/// authorization remains in `allowed_routes`; this type intentionally only
/// describes the locally exposed protocol/port surface.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedLocalPort {
    pub allow: Vec<PortSelector>,
    #[serde(default)]
    pub deny: Vec<PortSelector>,
    #[serde(default = "default_port_source_selector")]
    pub r#for: RouteSourceSelector,
}

fn default_port_source_selector() -> RouteSourceSelector {
    RouteSourceSelector::Keyword("any_known".into())
}

impl AllowedLocalPort {
    pub fn permits(&self, source: &str, protocol: Protocol, port: u16, known: bool) -> bool {
        self.r#for.matches(source, known)
            && self
                .allow
                .iter()
                .any(|selector| selector.matches(protocol, port))
            && !self
                .deny
                .iter()
                .any(|selector| selector.matches(protocol, port))
    }

    pub fn denies(&self, source: &str, protocol: Protocol, port: u16, known: bool) -> bool {
        self.r#for.matches(source, known)
            && self
                .deny
                .iter()
                .any(|selector| selector.matches(protocol, port))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortSelector {
    All,
    Protocol(Protocol),
    PortRange {
        protocol: Protocol,
        first: u16,
        last: u16,
    },
}

impl PortSelector {
    fn matches(&self, protocol: Protocol, port: u16) -> bool {
        match self {
            Self::All => true,
            Self::Protocol(expected) => *expected == protocol,
            Self::PortRange {
                protocol: expected,
                first,
                last,
            } => *expected == protocol && (*first..=*last).contains(&port),
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        if value == "all" {
            return Ok(Self::All);
        }
        match value {
            "tcp" => return Ok(Self::Protocol(Protocol::Tcp)),
            "udp" => return Ok(Self::Protocol(Protocol::Udp)),
            "icmp" => return Ok(Self::Protocol(Protocol::Icmp)),
            "icmpv6" => return Ok(Self::Protocol(Protocol::Icmpv6)),
            _ => {}
        };
        let Some((protocol, range)) = value.split_once('(') else {
            return Err("must be all, tcp, udp, icmp, icmpv6, tcp(PORT), or udp(PORT)".into());
        };
        let range = range
            .strip_suffix(')')
            .ok_or_else(|| "has an unclosed port range".to_owned())?;
        let protocol = match protocol {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => return Err("port ranges are supported only for tcp and udp".into()),
        };
        let (first, last) = match range.split_once(':') {
            Some((first, last)) => (first, last),
            None => (range, range),
        };
        let first = first
            .parse::<u16>()
            .map_err(|_| "has an invalid first port")?;
        let last = last
            .parse::<u16>()
            .map_err(|_| "has an invalid last port")?;
        if first == 0 || last == 0 || first > last {
            return Err("port range must be within 1..=65535 and ordered".into());
        }
        Ok(Self::PortRange {
            protocol,
            first,
            last,
        })
    }
}

impl std::str::FromStr for PortSelector {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl<'de> Deserialize<'de> for PortSelector {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

impl AllowedRoute {
    pub fn permits(&self, source: &str, destination: std::net::IpAddr, known: bool) -> bool {
        let source_allowed = self.r#for.matches(source, known);
        source_allowed
            && self
                .allow
                .iter()
                .any(|prefix| prefix.contains(&destination))
            && !self.deny.iter().any(|prefix| prefix.contains(&destination))
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum RouteSourceSelector {
    Nodes(Vec<String>),
    Keyword(String),
}

impl Default for RouteSourceSelector {
    fn default() -> Self {
        Self::Nodes(Vec::new())
    }
}

impl RouteSourceSelector {
    pub fn matches(&self, source: &str, known: bool) -> bool {
        match self {
            // An empty node list matches nothing. Validation rejects empty
            // `for`, but programmatic construction must not fail open via
            // `all()` on an empty iterator.
            Self::Nodes(nodes) if nodes.is_empty() => false,
            Self::Nodes(nodes) if nodes.iter().all(|node| node.starts_with('!')) => {
                !nodes.iter().any(|node| &node[1..] == source)
            }
            Self::Nodes(nodes) => nodes.iter().any(|node| node == source),
            Self::Keyword(value) => match value.as_str() {
                "any_known" => known,
                "any_inc_unknown" => true,
                _ => false,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct RouteImport {
    pub prefix: IpNet,
    pub candidates: Vec<RouteCandidate>,
}

#[derive(Debug, Clone)]
pub struct DomainRouteImport {
    pub set_id: SetId,
    pub candidates: Vec<RouteCandidate>,
}

#[derive(Debug, Clone)]
pub struct RouteCandidate {
    pub node: String,
    pub priority: u32,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),
    #[error("configuration error: {0}")]
    Invalid(String),
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let config = Self::parse(
            &fs::read_to_string(path)?,
            path.parent().unwrap_or_else(|| Path::new(".")),
        )?;
        config.warn_identity_key_permissions();
        Ok(config)
    }

    /// Parses YAML text and validates the result. Relative site-set paths
    /// resolve against `base`.
    pub fn parse(yaml: &str, base: &Path) -> Result<Self, ConfigError> {
        let config = serde_yaml::from_str::<raw::RawConfig>(yaml)?.into_config(base)?;
        config.validate()?;
        Ok(config)
    }

    /// Warns when the identity key file is readable beyond its owner.
    /// `save_secret` writes `0600`, but a copied-in key may be world-readable;
    /// loading still succeeds so existing setups keep working.
    fn warn_identity_key_permissions(&self) {
        #[cfg(unix)]
        if let Some(path) = self.identity_key_path.as_ref()
            && let Ok(metadata) = std::fs::metadata(path)
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o077 != 0 {
                tracing::warn!(
                    path = %path,
                    "identity key file is readable by group or others; run `chmod 600` on it"
                );
            }
        }
    }

    pub fn fec_possible(&self) -> bool {
        repair_rate_milli(self.repair_rate) != 0
            || self
                .connect_to
                .iter()
                .any(|target| target.repair_rate_milli() != 0)
    }

    /// The carriers of the listener and of every peer endpoint.
    fn carrier_protocols(&self) -> impl Iterator<Item = CarrierProtocol> + '_ {
        self.listen_endpoint()
            .ok()
            .map(|(protocol, _)| protocol)
            .into_iter()
            .chain(
                self.peers
                    .values()
                    .flat_map(|peer| &peer.endpoints)
                    .map(|endpoint| endpoint.protocol),
            )
    }

    pub fn has_bare_carrier(&self) -> bool {
        self.carrier_protocols().any(CarrierProtocol::is_bare_udp)
    }

    pub fn has_full_quic_carrier(&self) -> bool {
        self.carrier_protocols()
            .any(|protocol| !protocol.is_bare_udp())
    }

    pub fn load_identity(&self) -> Result<ed25519_dalek::SigningKey, identity::IdentityError> {
        let env_key = match env::var_os(IDENTITY_KEY_ENV) {
            Some(value) => Some(value.into_string().map_err(|_| {
                identity::IdentityError::InvalidKey(format!(
                    "{IDENTITY_KEY_ENV} must contain valid UTF-8"
                ))
            })?),
            None => None,
        };
        self.load_identity_with_env(env_key.as_deref())
    }

    fn load_identity_with_env(
        &self,
        env_key: Option<&str>,
    ) -> Result<ed25519_dalek::SigningKey, identity::IdentityError> {
        if let Some(key) = env_key {
            return identity::decode_secret(key);
        }
        match (&self.identity_key, &self.identity_key_path) {
            (Some(key), None) => identity::decode_secret(key.expose()),
            (None, Some(path)) => identity::load_secret(path),
            _ => Err(identity::IdentityError::InvalidKey(format!(
                "configure identity_key, identity_key_path, or {IDENTITY_KEY_ENV}"
            ))),
        }
    }

    /// The listener carrier and bind address. An omitted `listen` binds the
    /// wildcard of the first `connect_to` endpoint's address family.
    pub fn listen_endpoint(&self) -> Result<(CarrierProtocol, SocketAddr), ConfigError> {
        if let Some(listen) = self.listen {
            return Ok((listen.protocol, listen.address));
        }
        let endpoint = self
            .connect_to
            .iter()
            .filter_map(|target| self.peers.get(target.peer_name()))
            .flat_map(|peer| &peer.endpoints)
            .next()
            .ok_or_else(|| {
                ConfigError::Invalid(
                    "listen may be omitted only for a node with a connect_to endpoint".into(),
                )
            })?;
        let peer_uses_ipv6 = endpoint
            .address
            .parse::<SocketAddr>()
            .is_ok_and(|address| address.is_ipv6());
        let wildcard = if peer_uses_ipv6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        Ok((endpoint.protocol, SocketAddr::new(wildcard, 0)))
    }

    pub fn status_socket(&self) -> String {
        self.runtime
            .status_socket
            .clone()
            .unwrap_or_else(|| Self::default_status_socket(&self.id))
    }

    pub fn default_status_socket(node_id: &str) -> String {
        format!("{}/{node_id}.sock", Self::default_status_socket_dir())
    }

    pub fn default_status_socket_dir() -> &'static str {
        if cfg!(target_os = "linux") {
            "/run/tinect"
        } else {
            "/var/run/tinect"
        }
    }

    fn site(&self, selector: &RouteSelector) -> Option<&SiteSet> {
        self.route_sets.site(selector.set)
    }

    fn prefixes(&self, selector: &RouteSelector) -> &[IpNet] {
        self.site(selector).map_or(&[], SiteSet::prefixes)
    }

    /// The set of `selector` when it contains domain rules.
    fn domain_set(&self, selector: &RouteSelector) -> Option<SetId> {
        self.site(selector)
            .is_some_and(SiteSet::has_domains)
            .then_some(selector.set)
    }

    /// Every route selector: peer routes, path overrides and direct routes.
    fn route_selectors(&self) -> impl Iterator<Item = &RouteSelector> {
        let peers = self.peers.values().flat_map(|peer| {
            peer.routes.iter().map(|route| &route.selector).chain(
                peer.paths
                    .iter()
                    .flat_map(|path| path.override_routes.iter())
                    .filter_map(RouteOverride::selector),
            )
        });
        let direct = self
            .direct
            .iter()
            .flat_map(|direct| direct.routes.iter().map(|route| &route.selector));
        peers.chain(direct)
    }

    /// Groups route entries declared under peers into the routing engine's
    /// prefix/candidate representation.
    pub fn route_imports(&self) -> Vec<RouteImport> {
        self.effective_route_imports_for_active_leases(&HashMap::new())
    }

    /// Every destination this node keeps a source circuit to: peers with
    /// explicit paths, path policies, and every IP or domain route candidate.
    /// Reconciliation, route snapshots and status all use this one set.
    pub fn circuit_destinations(&self) -> BTreeSet<String> {
        let routed = self
            .route_imports()
            .into_iter()
            .flat_map(|route| route.candidates)
            .chain(
                self.domain_route_imports()
                    .into_iter()
                    .flat_map(|route| route.candidates),
            )
            .map(|candidate| candidate.node);
        self.peers
            .iter()
            .filter(|(_, peer)| !peer.paths.is_empty())
            .map(|(name, _)| name.clone())
            .chain(self.path_policies.keys().cloned())
            .chain(routed)
            .collect()
    }

    /// Returns the source CIDRs explicitly bound to each configured peer.
    /// Route priority and route overrides intentionally do not participate in
    /// this identity authorization relation.
    pub fn source_bindings(&self) -> Vec<(IpNet, VerifyingKey)> {
        self.peers
            .values()
            .flat_map(|peer| {
                peer.bind_addresses
                    .iter()
                    .copied()
                    .chain(peer.routes.iter().filter_map(PeerRoute::bound_prefix))
                    .map(|prefix| (prefix, peer.public_key))
            })
            .collect()
    }

    pub fn domain_route_imports(&self) -> Vec<DomainRouteImport> {
        self.effective_domain_route_imports_for_active_leases(&HashMap::new())
    }

    pub fn domain_site_ids(&self) -> Vec<SetId> {
        let mut ids = self
            .route_selectors()
            .filter_map(|selector| self.domain_set(selector))
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    pub fn direct_prefix_routes(&self) -> Vec<(IpNet, u32)> {
        self.direct
            .iter()
            .flat_map(|direct| &direct.routes)
            .flat_map(|route| {
                self.prefixes(&route.selector)
                    .iter()
                    .map(|prefix| (*prefix, route.priority))
            })
            .collect()
    }

    pub fn direct_domain_routes(&self) -> Vec<(SetId, u32)> {
        self.direct
            .iter()
            .flat_map(|direct| &direct.routes)
            .filter_map(|route| Some((self.domain_set(&route.selector)?, route.priority)))
            .collect()
    }

    /// Builds routes from overrides captured in active circuit leases.  The
    /// input is immutable lease metadata, so route selection does not need
    /// to rediscover a path or retain a mutable "previous path" cache.
    pub fn effective_route_imports_for_active_leases(
        &self,
        active_overrides: &HashMap<String, Vec<RouteOverride>>,
    ) -> Vec<RouteImport> {
        self.group_candidates(active_overrides, |selector| {
            self.prefixes(selector).iter().copied()
        })
        .into_iter()
        .map(|(prefix, candidates)| RouteImport { prefix, candidates })
        .collect()
    }

    pub fn effective_domain_route_imports_for_active_leases(
        &self,
        active_overrides: &HashMap<String, Vec<RouteOverride>>,
    ) -> Vec<DomainRouteImport> {
        self.group_candidates(active_overrides, |selector| self.domain_set(selector))
            .into_iter()
            .map(|(set_id, candidates)| DomainRouteImport { set_id, candidates })
            .collect()
    }

    /// Groups every peer route, and every candidate a peer's active overrides
    /// add, under the keys `keys` derives from its selector.
    fn group_candidates<K: Ord, I: IntoIterator<Item = K>>(
        &self,
        active_overrides: &HashMap<String, Vec<RouteOverride>>,
        keys: impl Fn(&RouteSelector) -> I,
    ) -> BTreeMap<K, Vec<RouteCandidate>> {
        let mut grouped = BTreeMap::new();
        for (node, peer) in &self.peers {
            let overrides = active_overrides.get(node).map_or(&[][..], Vec::as_slice);
            for route in &peer.routes {
                if let Some(priority) = route.priority_under(overrides) {
                    for key in keys(&route.selector) {
                        upsert_candidate(&mut grouped, key, node, priority);
                    }
                }
            }
            for (selector, priority) in overrides
                .iter()
                .filter_map(|route| route.added_candidate(&peer.routes))
            {
                for key in keys(selector) {
                    upsert_candidate(&mut grouped, key, node, priority);
                }
            }
        }
        grouped
    }

    /// Returns the overrides for the configured manual path corresponding to
    /// a wire path. Callers that create a circuit lease capture this value so
    /// later route refreshes do not need to infer the path again.
    pub fn route_overrides_for_wire(
        &self,
        directory: &NodeDirectory,
        destination: &str,
        wire_path: &[NodeId],
    ) -> Vec<RouteOverride> {
        self.peers
            .get(destination)
            .and_then(|peer| configured_path_for_wire(peer, directory, wire_path))
            .map(|configured| configured.override_routes.clone())
            .unwrap_or_default()
    }

    /// Resolves the DNS upstream precedence for one Circuit lease:
    /// path override, destination peer override, then the global FakeIP list.
    pub fn upstream_dns_for_wire(
        &self,
        directory: &NodeDirectory,
        destination: &str,
        wire_path: &[NodeId],
    ) -> Vec<DnsServer> {
        let Some(peer) = self.peers.get(destination) else {
            return Vec::new();
        };
        configured_path_for_wire(peer, directory, wire_path)
            .and_then(|configured| configured.override_upstream_dns.clone())
            .or_else(|| peer.upstream_dns.clone())
            .or_else(|| self.fake_ip.as_ref().map(|fake| fake.upstream_dns.clone()))
            .unwrap_or_default()
    }

    /// Returns all prefixes that may be introduced by a path override. These
    /// prefixes are needed by the host routing plan even before a circuit is
    /// active.
    pub fn override_route_prefixes(&self) -> Vec<IpNet> {
        let mut prefixes = self
            .peers
            .values()
            .flat_map(|peer| peer.paths.iter())
            .flat_map(|path| path.override_routes.iter())
            .filter(|route| route.priority_for(0).is_some())
            .filter_map(RouteOverride::selector)
            .flat_map(|selector| self.prefixes(selector).iter().copied())
            .collect::<Vec<_>>();
        prefixes.sort_unstable();
        prefixes.dedup();
        prefixes
    }

    /// Returns only declared prefixes that need a host routing-table entry.
    ///
    /// A TUN address with a subnet mask already installs its connected route
    /// in the host.  More-specific peer routes inside that subnet must still
    /// participate in Tinect's encrypted route selection, but installing
    /// them again would override the connected route and needlessly alter
    /// local host routing.
    pub fn managed_route_imports(&self) -> Vec<RouteImport> {
        let mut routes = self.route_imports();
        let existing = routes
            .iter()
            .map(|route| route.prefix)
            .collect::<HashSet<_>>();
        for prefix in self.override_route_prefixes() {
            if !existing.contains(&prefix) {
                routes.push(RouteImport {
                    prefix,
                    candidates: Vec::new(),
                });
            }
        }
        for (prefix, _) in self.direct_prefix_routes() {
            if !routes.iter().any(|route| route.prefix == prefix) {
                routes.push(RouteImport {
                    prefix,
                    candidates: Vec::new(),
                });
            }
        }
        if let Some(fake) = &self.fake_ip {
            for prefix in [
                Some(fake.ipv4_pool),
                (!fake.disable_ipv6).then_some(fake.ipv6_pool),
            ]
            .into_iter()
            .flatten()
            {
                if !routes.iter().any(|route| route.prefix == prefix) {
                    routes.push(RouteImport {
                        prefix,
                        candidates: Vec::new(),
                    });
                }
            }
        }
        routes
            .into_iter()
            .filter(|route| {
                !self.tun.addresses.iter().any(|local_prefix| {
                    local_prefix.prefix_len() <= route.prefix.prefix_len()
                        && local_prefix.contains(&route.prefix.network())
                })
            })
            .collect()
    }

    /// Resolves a peer name to its wire identity for the static status
    /// snapshot. Node names never cross the network boundary; wire protocols
    /// use the stable hash of the configured Ed25519 public key instead. A
    /// running daemon resolves names through its [`NodeDirectory`].
    pub fn peer_identity(&self, name: &str) -> Option<NodeId> {
        self.peers
            .get(name)
            .map(|peer| NodeId::of(&peer.public_key))
    }

    /// Builds the identity directory of this node from its loaded public key
    /// and the configured peer keys.
    pub fn node_directory(&self, local_key: &VerifyingKey) -> NodeDirectory {
        NodeDirectory::new(
            &self.id,
            local_key,
            self.peers
                .iter()
                .map(|(name, peer)| (name.clone(), peer.public_key)),
        )
    }
}

/// The configured manual path of `peer` whose nodes are exactly `wire_path`.
fn configured_path_for_wire<'a>(
    peer: &'a Peer,
    directory: &NodeDirectory,
    wire_path: &[NodeId],
) -> Option<&'a ConfiguredPath> {
    peer.paths.iter().find(|configured| {
        configured.path.len() == wire_path.len()
            && configured
                .path
                .iter()
                .zip(wire_path)
                .all(|(name, identity)| directory.identity(name) == Some(*identity))
    })
}

fn upsert_candidate<K: Ord>(
    grouped: &mut BTreeMap<K, Vec<RouteCandidate>>,
    key: K,
    node: &str,
    priority: u32,
) {
    let candidates = grouped.entry(key).or_default();
    match candidates
        .iter_mut()
        .find(|candidate| candidate.node == node)
    {
        Some(candidate) => candidate.priority = candidate.priority.max(priority),
        None => candidates.push(RouteCandidate {
            node: node.to_owned(),
            priority,
        }),
    }
}
#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::node;

    const LISTEN: &str = "listen: quic://127.0.0.1:4433";
    const ROUTES: &str = "routes: [{ip_cidr: 10.64.0.2/32, priority: 100}]";
    const NODE: &str = "id: a\nidentity_key_path: /tmp/a.key\nlisten: quic://127.0.0.1:4433\ntun: {name: tinea, addresses: [10.64.0.1/32]}\n";
    const FAKE_IP: &str =
        "fake_ip:\n  listen: 127.0.0.1:5354\n  upstream_dns: [1.1.1.1]\n  disable_ipv6: true\n";

    fn key() -> String {
        identity::encode_public(&identity::generate().verifying_key())
    }

    fn parse(yaml: &str) -> Result<Config, ConfigError> {
        Config::parse(yaml, Path::new("."))
    }

    /// Converts `yaml` without [`Config::validate`], for queries over
    /// sections the host platform rejects.
    fn convert(yaml: &str, base: &Path) -> Result<Config, ConfigError> {
        serde_yaml::from_str::<raw::RawConfig>(yaml)?.into_config(base)
    }

    /// Writes `yaml` to `dir` and loads it with its site sets.
    fn load_in(dir: &Path, yaml: &str) -> Result<Config, ConfigError> {
        let path = dir.join("node.yaml");
        fs::write(&path, yaml).unwrap();
        Config::load(path)
    }

    /// Node `a` with peer `b`: one endpoint, an IP route, a manual path
    /// without overrides, and a dial target.
    fn config_yaml() -> String {
        format!(
            "{NODE}peers:\n  b:\n    public_key: {}\n    endpoints: [quic://127.0.0.1:4434]\n    {ROUTES}\n    paths:\n      - path: [a, b]\n        override_routes: []\nconnect_to: [b]\n",
            key()
        )
    }

    fn config() -> Config {
        parse(&config_yaml()).unwrap()
    }

    /// [`config`] with `from` replaced by `to` in its YAML.
    fn config_where(from: &str, to: &str) -> Result<Config, ConfigError> {
        let yaml = config_yaml();
        assert!(yaml.contains(from), "{from}");
        parse(&yaml.replace(from, to))
    }

    /// [`config`] whose manual path to `b` has the `overrides` YAML list.
    fn with_overrides(overrides: &str) -> Result<Config, ConfigError> {
        config_where(
            "override_routes: []",
            &format!("override_routes: {overrides}"),
        )
    }

    fn endpoint(url: &str) -> CarrierEndpoint {
        CarrierEndpoint::parse(url, "endpoint").unwrap()
    }

    fn path_overrides(configured: &Config) -> Vec<RouteOverride> {
        configured.peers["b"].paths[0].override_routes.clone()
    }

    #[test]
    fn source_bindings_combine_explicit_addresses_and_bound_ip_routes() {
        let b_key = identity::generate().verifying_key();
        let c_key = identity::generate().verifying_key();
        let configured = parse(&format!(
            "{NODE}peers:\n  b:\n    public_key: {}\n    endpoints: []\n    bind_addresses: [10.0.0.1/32]\n    routes: [{{ip_cidr: 10.0.0.2/32, bind: true}}]\n  c:\n    public_key: {}\n    endpoints: []\n    bind_addresses: [10.0.0.1/32]\n",
            identity::encode_public(&b_key),
            identity::encode_public(&c_key),
        ))
        .unwrap();

        let bindings = configured.source_bindings();
        assert!(bindings.contains(&("10.0.0.1/32".parse().unwrap(), b_key)));
        assert!(bindings.contains(&("10.0.0.1/32".parse().unwrap(), c_key)));
        assert!(bindings.contains(&("10.0.0.2/32".parse().unwrap(), b_key)));
    }

    #[test]
    fn direct_routes_cannot_create_source_bindings() {
        let error = config_where(
            "connect_to: [b]\n",
            "connect_to: [b]\ndirect:\n  dscp: 46\n  conntrack_zone: 32123\n  routes: [{ip_cidr: 10.0.0.1/32, bind: true}]\n",
        )
        .unwrap_err();
        #[cfg(target_os = "linux")]
        assert!(
            error
                .to_string()
                .contains("direct.routes[0].bind is not supported")
        );
        #[cfg(not(target_os = "linux"))]
        assert!(
            error
                .to_string()
                .contains("direct is supported only on Linux")
        );
    }

    #[test]
    fn pure_ip_site_sets_load_relative_to_config_without_fake_ip() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("cidrs.txt"),
            "ip-cidr:192.0.2.0/24\nip-cidr:2001:db8::/32\n",
        )
        .unwrap();
        let key = key();
        let yaml = format!(
            "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n    routes: [{{site_set: ./cidrs.txt, priority: 90}}]\n"
        );
        fs::write(dir.path().join("node.yaml"), yaml).unwrap();
        let configured = Config::load(dir.path().join("node.yaml")).unwrap();
        assert!(configured.fake_ip.is_none());
        assert_eq!(configured.route_imports().len(), 2);
    }

    #[test]
    fn domain_routes_and_mixed_site_sets_require_fake_ip() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("mixed.txt"),
            "example.test\nip-cidr:192.0.2.0/24\n",
        )
        .unwrap();
        let key = key();
        for selector in ["domain: example.test", "site_set: ./mixed.txt"] {
            let yaml = format!(
                "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n    routes: [{{{selector}, priority: 90}}]\n"
            );
            fs::write(dir.path().join("node.yaml"), yaml).unwrap();
            let error = Config::load(dir.path().join("node.yaml")).unwrap_err();
            assert!(error.to_string().contains("require fake_ip"));
        }
    }

    #[test]
    fn identical_site_sets_share_one_set_id() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), "example.test\n").unwrap();
        fs::write(dir.path().join("b.txt"), " example.test # duplicate\n").unwrap();
        let key = key();
        let yaml = format!(
            "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\n{FAKE_IP}peers:\n  b:\n    public_key: {key}\n    endpoints: []\n    routes:\n      - {{site_set: ./a.txt, priority: 100}}\n      - {{site_set: ./b.txt, priority: 80}}\n"
        );
        fs::write(dir.path().join("node.yaml"), yaml).unwrap();
        let configured = Config::load(dir.path().join("node.yaml")).unwrap();
        let routes = &configured.peers["b"].routes;
        assert_eq!(routes[0].selector.set, routes[1].selector.set);
        assert_ne!(routes[0].selector.source, routes[1].selector.source);
        assert_eq!(
            configured.domain_route_imports()[0].candidates[0].priority,
            100
        );
    }

    #[test]
    fn direct_routes_reuse_peer_sets_without_copying_contents() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("peer.txt"), "example.test\n").unwrap();
        fs::write(
            dir.path().join("direct.txt"),
            " example.test # same normalized contents\n",
        )
        .unwrap();
        let key = key();
        let yaml = format!(
            "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\n{FAKE_IP}direct:\n  fallback: false\n  dscp: 46\n  conntrack_zone: 32123\n  routes:\n    - {{site_set: ./direct.txt, priority: 100}}\n    - {{ip_cidr: 192.0.2.0/24, priority: 80}}\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n    routes: [{{site_set: ./peer.txt, priority: 100}}]\n    paths:\n      - path: [a, b]\n        override_routes: [{{site_set: ./peer.txt, priority: 100}}]\n"
        );
        let configured = convert(&yaml, dir.path()).unwrap();

        let peer_set = configured.peers["b"].routes[0].selector.set;
        let direct = configured.direct.as_ref().unwrap();
        assert_eq!(direct.routes[0].selector.set, peer_set);
        assert_eq!(
            path_overrides(&configured)[0].selector().unwrap().set,
            peer_set
        );
        assert!(!direct.fallback);
        assert_eq!(configured.route_sets.entry_count(peer_set), 1);
        assert_eq!(configured.direct_domain_routes(), vec![(peer_set, 100)]);
        assert_eq!(
            configured.direct_prefix_routes(),
            vec![("192.0.2.0/24".parse().unwrap(), 80)]
        );
    }

    #[test]
    fn peer_public_keys_must_be_canonical_and_unique() {
        let key = key();
        let error = parse(&format!(
            "{NODE}peers:\n  b:\n    public_key: ' {key} '\n    endpoints: []\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("peers.b.public_key"));

        let error = parse(&format!(
            "{NODE}peers:\n  b:\n    public_key: {key}\n    endpoints: []\n  c:\n    public_key: {key}\n    endpoints: []\n"
        ))
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("peers.c.public_key duplicates another configured peer identity")
        );
    }

    #[test]
    fn invalid_peer_public_key_is_rejected() {
        let error = parse(&format!(
            "{NODE}peers:\n  b:\n    public_key: not-a-canonical-key\n    endpoints: []\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("peers.b.public_key"));
    }

    #[test]
    fn effective_routes_apply_exact_disable_and_add_new_prefix() {
        let configured = with_overrides(
            "[{ip_cidr: 10.64.0.2/32, priority: 0}, {ip_cidr: 192.0.2.0/24, priority: 80}]",
        )
        .unwrap();
        let imports = configured.effective_route_imports_for_active_leases(&HashMap::from([(
            "b".into(),
            path_overrides(&configured),
        )]));
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].prefix, "192.0.2.0/24".parse().unwrap());
        assert_eq!(imports[0].candidates[0].priority, 80);
    }

    #[test]
    fn effective_routes_apply_wildcard_delta_and_disable_at_zero() {
        let configured = with_overrides("[{priority_delta: -100}]").unwrap();
        assert!(
            configured
                .effective_route_imports_for_active_leases(&HashMap::from([(
                    "b".into(),
                    path_overrides(&configured),
                )]))
                .is_empty()
        );

        let imports = configured.effective_route_imports_for_active_leases(&HashMap::from([(
            "b".into(),
            vec![RouteOverride::Wildcard(OverridePriority::Delta(-40))],
        )]));
        assert_eq!(imports[0].candidates[0].priority, 60);
    }

    #[test]
    fn effective_routes_use_overrides_captured_in_the_active_lease() {
        let configured = config();
        let selector = configured.peers["b"].routes[0].selector.clone();
        let active_leases = HashMap::from([(
            "b".into(),
            vec![RouteOverride::Selector {
                selector,
                priority: 0,
            }],
        )]);
        assert!(
            configured
                .effective_route_imports_for_active_leases(&active_leases)
                .is_empty()
        );
    }

    #[test]
    fn captures_manual_path_overrides_for_a_wire_path() {
        let mut configured = with_overrides("[{ip_cidr: 10.64.0.2/32, priority: 75}]").unwrap();
        let overrides = path_overrides(&configured);
        configured.peers.get_mut("b").unwrap().paths[0].path = vec!["b".into()];
        let wire_path = vec![configured.peer_identity("b").unwrap()];

        assert_eq!(
            configured.route_overrides_for_wire(
                &crate::test_support::directory(&configured),
                "b",
                &wire_path
            ),
            overrides
        );
        assert!(
            configured
                .route_overrides_for_wire(
                    &crate::test_support::directory(&configured),
                    "unknown",
                    &wire_path
                )
                .is_empty()
        );
    }

    #[test]
    fn dns_upstreams_follow_path_peer_global_precedence() {
        let mut configured = config();
        configured.identity_key_path = None;
        configured.identity_key = Some(identity::encode_secret(&identity::generate()));
        configured.fake_ip = Some(
            serde_yaml::from_str(
                "listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true\n",
            )
            .unwrap(),
        );
        let peer: Vec<DnsServer> = serde_yaml::from_str("[8.8.8.8]\n").unwrap();
        let path: Vec<DnsServer> = serde_yaml::from_str("[9.9.9.9:5353]\n").unwrap();
        let wire_path = vec![
            crate::test_support::directory(&configured).local(),
            configured.peer_identity("b").unwrap(),
        ];

        assert_eq!(
            configured.upstream_dns_for_wire(
                &crate::test_support::directory(&configured),
                "b",
                &wire_path
            )[0]
            .socket_addr(),
            "1.1.1.1:53".parse().unwrap()
        );
        configured.peers.get_mut("b").unwrap().upstream_dns = Some(peer);
        assert_eq!(
            configured.upstream_dns_for_wire(
                &crate::test_support::directory(&configured),
                "b",
                &wire_path
            )[0]
            .socket_addr(),
            "8.8.8.8:53".parse().unwrap()
        );
        configured.peers.get_mut("b").unwrap().paths[0].override_upstream_dns = Some(path);
        assert_eq!(
            configured.upstream_dns_for_wire(
                &crate::test_support::directory(&configured),
                "b",
                &wire_path
            )[0]
            .socket_addr(),
            "9.9.9.9:5353".parse().unwrap()
        );
    }

    #[test]
    fn dns_upstream_overrides_require_fake_ip_and_cannot_be_empty() {
        let mut configured = config();
        configured.peers.get_mut("b").unwrap().upstream_dns = Some(Vec::new());
        assert!(configured.validate().is_err());

        configured.peers.get_mut("b").unwrap().upstream_dns =
            Some(serde_yaml::from_str("[8.8.8.8]\n").unwrap());
        assert!(configured.validate().is_err());

        configured.fake_ip = Some(
            serde_yaml::from_str(
                "listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true\n",
            )
            .unwrap(),
        );
        configured.peers.get_mut("b").unwrap().paths[0].override_upstream_dns = Some(Vec::new());
        assert!(configured.validate().is_err());
    }

    #[test]
    fn active_lease_overrides_do_not_depend_on_current_configured_path() {
        let configured = with_overrides("[{ip_cidr: 10.64.0.2/32, priority: 0}]").unwrap();
        let selector = configured.peers["b"].routes[0].selector.clone();

        let imports = configured.effective_route_imports_for_active_leases(&HashMap::from([(
            "b".into(),
            vec![RouteOverride::Selector {
                selector,
                priority: 55,
            }],
        )]));

        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].prefix, "10.64.0.2/32".parse().unwrap());
        assert_eq!(imports[0].candidates[0].priority, 55);
    }

    #[test]
    fn old_top_level_paths_are_rejected() {
        let key = key();
        let error = parse(&format!(
            "{NODE}peers:\n  b:\n    public_key: {key}\n    endpoints: []\npaths:\n  b: [[a, b]]\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `paths`"));
    }

    #[test]
    fn dns_servers_accept_literal_addresses_and_default_port() {
        let ipv4: DnsServer = serde_yaml::from_str("10.0.0.53\n").unwrap();
        assert_eq!(ipv4.socket_addr(), "10.0.0.53:53".parse().unwrap());
        let ipv6: DnsServer = serde_yaml::from_str("'[2001:db8::53]:5353'\n").unwrap();
        assert_eq!(ipv6.socket_addr(), "[2001:db8::53]:5353".parse().unwrap());
        let ipv6_default: DnsServer = serde_yaml::from_str("'[2001:db8::53]'\n").unwrap();
        assert_eq!(
            ipv6_default.socket_addr(),
            "[2001:db8::53]:53".parse().unwrap()
        );
        assert!(serde_yaml::from_str::<DnsServer>("dns.example\n").is_err());
        assert!(serde_yaml::from_str::<DnsServer>("10.0.0.53:0\n").is_err());
    }

    #[test]
    fn removed_health_checks_are_rejected() {
        let error = parse(&format!(
            "{}health_checks:\n  b:\n    targets: [127.0.0.1:443]\n    interval_secs: 1\n    fail_after: 1\n    recover_after: 1\n    hold_down_secs: 0\n",
            config_yaml()
        ))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `health_checks`"));
    }

    #[test]
    fn peer_endpoints_reject_zero_or_malformed_ports() {
        let with_endpoint = |url: &str| {
            config_where(
                "endpoints: [quic://127.0.0.1:4434]",
                &format!("endpoints: ['{url}']"),
            )
        };
        assert!(with_endpoint("quic://127.0.0.1:0").is_err());
        assert!(with_endpoint("quic://[2001:db8::1]:443").is_ok());
        let error = with_endpoint("quic://2001:db8::1:443").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("peers.b.endpoints[0] has an invalid address")
        );
    }

    #[test]
    fn invalid_peer_endpoint_scheme_is_rejected() {
        let error = config_where(
            "endpoints: [quic://127.0.0.1:4434]",
            "endpoints: ['garbage://127.0.0.1:4434']",
        )
        .unwrap_err();
        assert!(error.to_string().contains(
            "peers.b.endpoints[0] must use quicfull://, quic://, quicfull-faketcp:// or quic-faketcp://"
        ));
    }

    #[test]
    fn fake_tcp_reset_key_defaults_allows_custom_key_and_can_be_disabled() {
        let default = config();
        assert_eq!(
            default.fake_tcp_reset_key.as_bytes(),
            Some(DEFAULT_FAKE_TCP_RESET_KEY.as_bytes())
        );

        let disabled = config_where(
            "connect_to: [b]\n",
            "connect_to: [b]\nfake_tcp_reset_key: false\n",
        )
        .unwrap();
        assert_eq!(disabled.fake_tcp_reset_key.as_bytes(), None);

        let mut custom = default;
        custom.fake_tcp_reset_key = FakeTcpResetKey::Key("private-reset-key".into());
        custom.validate().unwrap();
        assert_eq!(
            custom.fake_tcp_reset_key.as_bytes(),
            Some(b"private-reset-key".as_slice())
        );

        custom.fake_tcp_reset_key = FakeTcpResetKey::Disabled(true);
        assert!(custom.validate().is_err());
        custom.fake_tcp_reset_key = FakeTcpResetKey::Key("".into());
        assert!(custom.validate().is_err());
    }

    #[test]
    fn nft_healthy_set_targets_validate_and_derive_names() {
        let targets = NftHealthySetConfig {
            prefix: Some("router_policy:tinect_healthy".into()),
            v6: Some("other:tinect_route_v6".into()),
            destroy_set: true,
            destroy_table: false,
            ..Default::default()
        }
        .targets()
        .unwrap();
        assert_eq!(targets.v4.unwrap().name, "tinect_healthy_v4");
        assert_eq!(targets.v6.unwrap().table, "other");
        assert!(targets.destroy_set);
        assert!(!targets.destroy_table);
    }

    #[test]
    fn nft_healthy_set_rejects_invalid_identity_and_collision() {
        for value in ["missing-separator", "a:", ":b", "a:b:c", "a:bad-name"] {
            let section = NftHealthySetConfig {
                prefix: Some(value.into()),
                ..Default::default()
            };
            assert!(section.targets().is_err(), "{value}");
        }
        let section = NftHealthySetConfig {
            v4: Some("router:tinect".into()),
            v6: Some("router:tinect".into()),
            ..Default::default()
        };
        assert!(section.targets().is_err());
    }

    #[test]
    fn nft_healthy_set_cleanup_defaults_to_disabled() {
        let section: NftHealthySetConfig = serde_yaml::from_str("prefix: table:set\n").unwrap();
        let targets = section.targets().unwrap();
        assert!(!targets.destroy_set);
        assert!(!targets.destroy_table);
    }

    #[test]
    fn nft_healthy_set_supports_explicit_family_targets_without_prefix() {
        let targets = NftHealthySetConfig {
            v4: Some("v4_table:healthy".into()),
            v6: Some("v6_table:healthy".into()),
            destroy_set: true,
            destroy_table: true,
            ..Default::default()
        }
        .targets()
        .unwrap();
        assert_eq!(targets.v4.as_ref().unwrap().table, "v4_table");
        assert_eq!(targets.v4.as_ref().unwrap().name, "healthy");
        assert_eq!(targets.v6.as_ref().unwrap().table, "v6_table");
        assert_eq!(targets.v6.as_ref().unwrap().name, "healthy");
        assert!(targets.destroy_set);
        assert!(targets.destroy_table);
    }

    #[test]
    fn nft_healthy_set_is_parsed_at_load_and_linux_only() {
        let result = config_where(
            "connect_to: [b]\n",
            "connect_to: [b]\nnft_healthy_set: {prefix: missing-separator}\n",
        );
        assert!(
            result.unwrap_err().to_string().contains(
                "nft_healthy_set.prefix must use exactly one non-empty <table>:<set> value"
            )
        );

        let result = config_where(
            "connect_to: [b]\n",
            "connect_to: [b]\nnft_healthy_set: {prefix: 'router:healthy', destroy_set: true}\n",
        );
        #[cfg(target_os = "linux")]
        {
            let targets = result.unwrap().nft_healthy_set.unwrap();
            assert_eq!(targets.v6.unwrap().name, "healthy_v6");
            assert!(targets.destroy_set);
        }
        #[cfg(not(target_os = "linux"))]
        assert!(result.unwrap_err().to_string().contains("only on Linux"));
    }

    #[test]
    fn legacy_local_fallback_is_rejected_as_an_unknown_field() {
        let key = key();
        let error = parse(&format!(
            "{NODE}local_route_fallback: [10.0.0.0/8]\npeers:\n  b:\n    public_key: {key}\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("local_route_fallback"));
    }

    #[test]
    fn route_candidate_uses_automatic_path_by_default() {
        let mut automatic = config();
        automatic.peers.get_mut("b").unwrap().paths.clear();
        assert!(automatic.validate().is_ok());
    }

    #[test]
    fn paths_and_path_policies_require_a_configured_destination() {
        let mut configured = config();
        configured.peers.get_mut("b").unwrap().paths = vec![ConfiguredPath {
            path: vec!["a".into(), "missing".into()],
            override_routes: Vec::new(),
            override_upstream_dns: None,
        }];
        assert!(configured.validate().is_err());

        configured.peers.get_mut("b").unwrap().paths.clear();
        configured
            .path_policies
            .insert("missing".into(), crate::topology::PathConstraint::default());
        assert!(configured.validate().is_err());

        configured.path_policies.remove("missing");
        configured
            .path_policies
            .insert("b".into(), crate::topology::PathConstraint::default());
        assert!(configured.validate().is_ok());
    }

    #[test]
    fn path_limits_match_the_open_protocol_boundary() {
        let mut configured = config();
        let mut path = (1..=15)
            .map(|index| format!("relay-{index}"))
            .collect::<Vec<_>>();
        path.insert(0, "a".into());
        path.push("b".into());
        configured.peers.get_mut("b").unwrap().paths = vec![ConfiguredPath {
            path,
            override_routes: Vec::new(),
            override_upstream_dns: None,
        }];
        let error = configured.validate().unwrap_err();
        assert!(error.to_string().contains("exceeds 16 nodes"));

        configured.peers.get_mut("b").unwrap().paths.clear();
        configured.path_policies.insert(
            "b".into(),
            crate::topology::PathConstraint {
                max_hops: Some(crate::circuit::MAX_OPEN_PATH_HOPS),
                ..Default::default()
            },
        );
        assert!(configured.validate().is_err());
        configured.path_policies.get_mut("b").unwrap().max_hops =
            Some(crate::circuit::MAX_OPEN_PATH_HOPS - 1);
        assert!(configured.validate().is_ok());
    }

    #[test]
    fn node_directory_maps_names_and_wire_identities_both_ways() {
        let configured = config();
        let local = crate::test_support::verifying_key("local");
        let directory = configured.node_directory(&local);
        let identity = configured.peer_identity("b").unwrap();
        assert_eq!(identity, NodeId::of(&configured.peers["b"].public_key));
        assert_eq!(directory.local(), NodeId::of(&local));
        assert_eq!(directory.identity(&configured.id), Some(directory.local()));
        assert_eq!(directory.identity("b"), Some(identity));
        assert_eq!(directory.name(&identity), Some("b"));
        assert_eq!(
            directory.name(&directory.local()),
            Some(configured.id.as_str())
        );
        assert_eq!(
            directory.peer_key_by_identity(&identity),
            directory.peer_key("b")
        );
        assert_eq!(directory.name(&node("not-a-peer")), None);
        assert_eq!(directory.peer_key_by_identity(&node("not-a-peer")), None);
        assert_eq!(directory.peer_key_by_identity(&directory.local()), None);
        assert_eq!(configured.peer_identity("not-a-peer"), None);
    }

    #[test]
    fn rejects_removed_peer_pmtu_field() {
        let key = key();
        let error = parse(&format!(
            "{NODE}peers:\n  b:\n    public_key: {key}\n    endpoints: []\n    pmtu: 1500\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `pmtu`"));
    }

    #[test]
    fn clamp_mss_can_be_disabled() {
        let configured = config_where(
            "tun: {name: tinea, addresses: [10.64.0.1/32]}",
            "tun: {name: tinea, addresses: [10.64.0.1/32], clamp_mss: false}",
        )
        .unwrap();
        assert!(!configured.tun.clamp_mss);
    }

    #[test]
    fn direct_validates_dscp_and_fwmark() {
        let mut configured = config();
        configured.direct = Some(DirectConfig {
            fallback: true,
            dscp: 63,
            fwmark: Some(0x100),
            conntrack_zone: 32123,
            routes: Vec::new(),
        });
        #[cfg(target_os = "linux")]
        assert!(configured.validate().is_ok());
        #[cfg(not(target_os = "linux"))]
        assert!(configured.validate().is_err());

        configured.direct.as_mut().unwrap().fwmark = None;
        #[cfg(target_os = "linux")]
        assert!(configured.validate().is_ok());

        configured.direct.as_mut().unwrap().dscp = 64;
        assert!(configured.validate().is_err());

        configured.direct.as_mut().unwrap().dscp = 46;
        configured.direct.as_mut().unwrap().conntrack_zone = 0;
        assert!(configured.validate().is_err());
    }

    #[test]
    fn direct_parses_zone_and_nonzero_fwmark() {
        let with_direct =
            |direct: &str| convert(&format!("{NODE}direct: {direct}\n"), Path::new("."));
        let direct = with_direct("{dscp: 46, fwmark: 0x100, conntrack_zone: 32123}")
            .unwrap()
            .direct
            .unwrap();
        assert!(!direct.fallback);
        assert_eq!(direct.fwmark, Some(0x100));
        assert_eq!(direct.conntrack_zone, 32123);
        assert!(direct.routes.is_empty());

        let zero = with_direct("{dscp: 46, fwmark: 0, conntrack_zone: 32123}").unwrap();
        assert!(zero.validate().is_err());

        let maximum = with_direct("{dscp: 46, fwmark: 0xffffffff, conntrack_zone: 65535}")
            .unwrap()
            .direct
            .unwrap();
        assert_eq!(maximum.fwmark, Some(u32::MAX));
        assert_eq!(maximum.conntrack_zone, u16::MAX);

        for invalid in [
            "{dscp: 46, fwmark: 0x100000000, conntrack_zone: 32123}",
            "{dscp: 46, fwmark: -1, conntrack_zone: 32123}",
            "{dscp: 46, conntrack_zone: 32123, unknown: 1}",
            "{dscp: 46}",
        ] {
            assert!(with_direct(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn debug_redacts_identity_and_reset_keys() {
        let mut configured = config();
        configured.identity_key = Some("SECRET-IDENTITY".into());
        configured.fake_tcp_reset_key = FakeTcpResetKey::Key("shared-secret".into());
        let rendered = format!("{configured:?}");
        assert!(!rendered.contains("SECRET-IDENTITY"));
        assert!(!rendered.contains("shared-secret"));
        assert!(rendered.contains("[redacted]"));
    }

    #[test]
    fn top_level_fwmark_must_be_nonzero_and_differ_from_direct() {
        let mut configured = config();
        configured.fwmark = Some(0);
        assert!(configured.validate().is_err());

        configured.fwmark = Some(0x100);
        configured.direct = Some(DirectConfig {
            fallback: false,
            dscp: 46,
            fwmark: Some(0x100),
            conntrack_zone: 32123,
            routes: Vec::new(),
        });
        assert!(configured.validate().is_err());

        configured.direct.as_mut().unwrap().fwmark = Some(0x200);
        #[cfg(target_os = "linux")]
        assert!(configured.validate().is_ok());
        #[cfg(not(target_os = "linux"))]
        assert!(configured.validate().is_err());
    }

    #[test]
    fn pcap_buffer_is_bounded() {
        let mut configured = config();
        configured.runtime.pcap_buffer_packets = 65_536;
        assert!(configured.validate().is_ok());
        configured.runtime.pcap_buffer_packets = 65_537;
        assert!(configured.validate().is_err());
    }

    #[test]
    fn empty_node_selector_matches_nothing() {
        let empty = RouteSourceSelector::Nodes(Vec::new());
        assert!(!empty.matches("anyone", true));
        assert!(!empty.matches("anyone", false));
    }

    #[test]
    fn removed_direct_fallback_key_is_rejected() {
        let key = key();
        let error = parse(&format!(
            "{NODE}direct_fallback:\n  dscp: 46\n  conntrack_zone: 32123\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n"
        ))
        .unwrap_err();
        assert!(error.to_string().contains("direct_fallback"));
    }

    #[test]
    fn link_health_has_safe_defaults_and_rejects_invalid_timeout() {
        let mut configured = config();
        assert_eq!(configured.link_health.keepalive_secs, 10);
        assert_eq!(configured.link_health.idle_timeout_secs, 35);
        assert_eq!(configured.link_health.reconnect_interval_secs, 2);

        configured.link_health.idle_timeout_secs = 10;
        assert!(configured.validate().is_err());
        configured.link_health.idle_timeout_secs = 60;
        configured.link_health.keepalive_secs =
            crate::timing::active().topology_advertisement_ttl_secs;
        assert!(configured.validate().is_err());
        configured.link_health.keepalive_secs = 10;
        configured.link_health.reconnect_interval_secs = 0;
        assert!(configured.validate().is_err());
    }

    #[test]
    fn path_migration_has_bounded_safe_defaults() {
        let mut configured = config();
        assert_eq!(configured.path_migration.readiness_stability_secs, 1);
        assert_eq!(configured.path_migration.deadline_secs, 5);
        assert_eq!(configured.path_migration.drain_timeout_secs, 1);
        configured.path_migration.readiness_stability_secs = 0;
        assert!(configured.validate().is_err());
        configured.path_migration = crate::config::PathMigrationConfig {
            readiness_stability_secs: 3,
            deadline_secs: 2,
            drain_timeout_secs: 1,
        };
        assert!(configured.validate().is_err());
        configured.path_migration = crate::config::PathMigrationConfig {
            readiness_stability_secs: 1,
            deadline_secs: 2,
            drain_timeout_secs: 0,
        };
        assert!(configured.validate().is_ok());
    }

    #[test]
    fn rejects_more_peers_than_one_lsa_can_advertise() {
        let mut configured = config();
        let peer = configured.peers["b"].clone();
        for index in 0..crate::topology::MAX_NEIGHBORS_PER_LSA {
            configured
                .peers
                .insert(format!("extra-{index}"), peer.clone());
        }
        assert!(configured.validate().is_err());
    }

    #[test]
    fn peer_permissions_default_connects_but_transit_requires_enablement() {
        let configured = config();
        assert!(configured.accept_connections);
        assert!(!configured.allow_transit);
        assert_eq!(configured.peers["b"].accept_connections, None);
        assert_eq!(configured.peers["b"].allow_transit, None);
        assert_eq!(configured.peers["b"].allow_relay, None);
        assert!(configured.peers["b"].accepts_connections(configured.accept_connections));
        assert!(!configured.peers["b"].allows_transit(configured.allow_transit));

        let mut denied = configured;
        denied.accept_connections = true;
        denied.allow_transit = true;
        assert!(denied.peers["b"].accepts_connections(denied.accept_connections));
        assert!(denied.peers["b"].allows_transit(denied.allow_transit));
        denied.peers.get_mut("b").unwrap().accept_connections = Some(true);
        denied.peers.get_mut("b").unwrap().allow_transit = Some(true);
        denied.peers.get_mut("b").unwrap().allow_relay = Some(true);
        assert!(denied.peers["b"].accepts_connections(denied.accept_connections));
        assert!(denied.peers["b"].allows_transit(denied.allow_transit));
        assert!(denied.peers["b"].allows_relay());
        denied.peers.get_mut("b").unwrap().accept_connections = Some(false);
        denied.peers.get_mut("b").unwrap().allow_transit = Some(false);
        assert_eq!(denied.peers["b"].accept_connections, Some(false));
        assert_eq!(denied.peers["b"].allow_transit, Some(false));
    }

    #[test]
    fn rejects_unknown_fields_and_non_loopback_metrics() {
        let error = parse(&format!("{NODE}allow_transitt: true\n")).unwrap_err();
        assert!(error.to_string().contains("allow_transitt"));

        let mut configured = config();
        configured.runtime.metrics_listen = Some("0.0.0.0:9900".parse().unwrap());
        assert!(configured.validate().is_err());
        configured.runtime.metrics_listen = Some("127.0.0.1:9900".parse().unwrap());
        assert!(configured.validate().is_ok());
    }

    #[test]
    fn shutdown_timeout_has_safe_default_and_range() {
        let configured = config();
        assert_eq!(configured.runtime.shutdown_timeout_secs, 10);
        let mut invalid = configured;
        invalid.runtime.shutdown_timeout_secs = 0;
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn lifecycle_hooks_are_optional_but_must_be_nonempty_and_nul_free() {
        assert!(serde_yaml::from_str::<LifecycleCommands>("echo ready").is_err());

        let mut configured = config();
        configured.post_up = Some(vec!["echo ready".into()].into());
        configured.pre_down = Some(vec!["echo stopping".into()].into());
        assert!(configured.validate().is_ok());

        configured.post_up = Some(vec!["  \n".into()].into());
        assert!(configured.validate().is_err());
        configured.post_up = Some(vec!["echo bad\0command".into()].into());
        assert!(configured.validate().is_err());
    }

    #[test]
    fn connect_to_must_name_a_unique_peer_with_an_endpoint() {
        let mut configured = config();
        configured.connect_to = vec!["missing".into()];
        assert!(configured.validate().is_err());

        configured.connect_to = vec!["b".into(), "b".into()];
        assert!(configured.validate().is_err());

        configured.connect_to = vec!["b".into()];
        configured.peers.get_mut("b").unwrap().endpoints.clear();
        assert!(configured.validate().is_err());
    }

    #[test]
    fn connect_to_supports_per_peer_repair_rate_without_changing_string_shorthand() {
        let configured = config_where(
            "connect_to: [b]\n",
            "repair_rate: 0.25\nconnect_to:\n  - peer: b\n    repair_rate: 0.75\n",
        )
        .unwrap();
        assert_eq!(configured.repair_rate, 0.25);
        assert_eq!(configured.connect_to[0].peer_name(), "b");
        assert_eq!(configured.connect_to[0].repair_rate_milli(), 750);

        let shorthand: Vec<ConnectTarget> = serde_yaml::from_str("[b]").unwrap();
        assert_eq!(shorthand[0].repair_rate_milli(), 0);
    }

    #[test]
    fn repair_rate_rejects_non_finite_or_excessive_values() {
        let mut configured = config();
        configured.repair_rate = 8.1;
        assert!(configured.validate().is_err());
        configured.repair_rate = f64::NAN;
        assert!(configured.validate().is_err());
        configured.repair_rate = 0.0009;
        assert!(configured.validate().is_err());
        configured.repair_rate = 0.0;
        configured.connect_to = vec![ConnectTarget::Configured(ConnectTargetConfig {
            peer: "b".into(),
            repair_rate: -0.1,
        })];
        assert!(configured.validate().is_err());
    }

    #[test]
    fn fec_possible_uses_the_wire_rate_precision() {
        let mut configured = config();
        configured.repair_rate = 0.0001;
        assert!(!configured.fec_possible());
        configured.repair_rate = 0.001;
        assert!(configured.fec_possible());

        configured.repair_rate = 0.0;
        configured.connect_to = vec![ConnectTarget::Configured(ConnectTargetConfig {
            peer: "b".into(),
            repair_rate: 0.0001,
        })];
        assert!(!configured.fec_possible());
    }

    #[test]
    fn allowed_route_requires_one_source_selector_and_an_allow_prefix() {
        let mut configured = config();
        configured.allowed_routes.push(AllowedRoute {
            allow: vec!["0.0.0.0/0".parse().unwrap()],
            deny: vec!["10.0.0.0/8".parse().unwrap()],
            r#for: RouteSourceSelector::Nodes(vec!["a".into()]),
        });
        assert!(configured.validate().is_ok());

        configured.allowed_routes[0].r#for = RouteSourceSelector::Nodes(vec!["!b".into()]);
        let result = configured.validate();
        assert!(result.is_ok(), "{result:?}");
        configured.allowed_routes[0].r#for =
            RouteSourceSelector::Nodes(vec!["a".into(), "!b".into()]);
        assert!(configured.validate().is_err());
        configured.allowed_routes[0].allow.clear();
        assert!(configured.validate().is_err());
    }

    #[test]
    fn allowed_route_for_supports_known_unknown_and_rejects_mixed_lists() {
        let mut configured = config();
        configured.allowed_routes.push(AllowedRoute {
            allow: vec!["0.0.0.0/0".parse().unwrap()],
            deny: vec![],
            r#for: RouteSourceSelector::Keyword("any_inc_unknown".into()),
        });
        assert!(configured.validate().is_ok());
        configured.allowed_routes[0].r#for =
            RouteSourceSelector::Nodes(vec!["A".into(), "!B".into()]);
        assert!(configured.validate().is_err());
    }

    #[test]
    fn allowed_local_ports_parse_ranges_default_to_known_and_deny_wins() {
        let mut configured = config();
        configured.allowed_local_ports = vec![AllowedLocalPort {
            allow: vec!["tcp(80:82)".parse().unwrap(), "icmp".parse().unwrap()],
            deny: vec!["tcp(81)".parse().unwrap()],
            r#for: default_port_source_selector(),
        }];
        assert!(configured.validate().is_ok());
        let rule = &configured.allowed_local_ports[0];
        assert!(rule.permits("b", Protocol::Tcp, 80, true));
        assert!(!rule.permits("b", Protocol::Tcp, 81, true));
        assert!(!rule.permits("unknown", Protocol::Icmp, 0, false));
        assert!("all".parse::<PortSelector>().is_ok());
        assert!("udp(53)".parse::<PortSelector>().is_ok());
        assert!("tcp(82:80)".parse::<PortSelector>().is_err());
        assert!("icmp(8)".parse::<PortSelector>().is_err());
    }

    #[test]
    fn policy_helpers_cover_all_selector_and_protocol_variants() {
        let from_string: ConnectTarget = String::from("b").into();
        let from_str: ConnectTarget = "b".into();
        assert_eq!(from_string.peer_name(), "b");
        assert_eq!(from_str.repair_rate(), 0.0);
        assert_eq!(repair_rate_milli(-1.0), 0);
        assert_eq!(repair_rate_milli(0.0006), 1);
        assert_eq!(
            repair_rate_milli(crate::fec::MAX_RATE + 1.0),
            (crate::fec::MAX_RATE * 1_000.0) as u16
        );

        let selectors = [
            ("all", PortSelector::All),
            ("tcp", PortSelector::Protocol(Protocol::Tcp)),
            ("udp", PortSelector::Protocol(Protocol::Udp)),
            ("icmp", PortSelector::Protocol(Protocol::Icmp)),
            ("icmpv6", PortSelector::Protocol(Protocol::Icmpv6)),
            (
                "tcp(80)",
                PortSelector::PortRange {
                    protocol: Protocol::Tcp,
                    first: 80,
                    last: 80,
                },
            ),
            (
                "udp(100:200)",
                PortSelector::PortRange {
                    protocol: Protocol::Udp,
                    first: 100,
                    last: 200,
                },
            ),
        ];
        for (wire, selector) in selectors {
            assert_eq!(
                serde_yaml::from_str::<PortSelector>(&format!("{wire}\n")).unwrap(),
                selector
            );
            assert_eq!(selector, wire.parse().unwrap());
        }
        for invalid in [
            "",
            "sctp",
            "tcp(",
            "tcp(x)",
            "tcp(0)",
            "tcp(2:1)",
            "icmp(8)",
            "tcp(1:2:3)",
        ] {
            assert!(invalid.parse::<PortSelector>().is_err(), "{invalid}");
        }
        assert!(PortSelector::All.matches(Protocol::Icmpv6, 0));
        assert!(PortSelector::Protocol(Protocol::Icmp).matches(Protocol::Icmp, 0));
        assert!(!PortSelector::Protocol(Protocol::Icmp).matches(Protocol::Icmpv6, 0));
        assert!(
            PortSelector::PortRange {
                protocol: Protocol::Udp,
                first: 100,
                last: 200,
            }
            .matches(Protocol::Udp, 150)
        );
        assert!(
            !PortSelector::PortRange {
                protocol: Protocol::Udp,
                first: 100,
                last: 200,
            }
            .matches(Protocol::Udp, 201)
        );

        let allowed = AllowedRoute {
            allow: vec!["192.0.2.0/24".parse().unwrap()],
            deny: vec!["192.0.2.128/25".parse().unwrap()],
            r#for: RouteSourceSelector::Nodes(vec!["peer".into()]),
        };
        assert!(allowed.permits("peer", "192.0.2.1".parse().unwrap(), true));
        assert!(!allowed.permits("other", "192.0.2.1".parse().unwrap(), true));
        assert!(!allowed.permits("peer", "192.0.2.200".parse().unwrap(), true));
        let ports = AllowedLocalPort {
            allow: vec![PortSelector::Protocol(Protocol::Tcp)],
            deny: vec![PortSelector::PortRange {
                protocol: Protocol::Tcp,
                first: 80,
                last: 80,
            }],
            r#for: RouteSourceSelector::Keyword("any_inc_unknown".into()),
        };
        assert!(ports.permits("unknown", Protocol::Tcp, 81, false));
        assert!(!ports.permits("unknown", Protocol::Tcp, 80, false));
        assert!(ports.denies("unknown", Protocol::Tcp, 80, false));
        assert!(!ports.denies("unknown", Protocol::Udp, 80, false));

        assert!(RouteSourceSelector::Nodes(vec!["peer".into()]).matches("peer", false));
        assert!(!RouteSourceSelector::Nodes(vec!["peer".into()]).matches("other", true));
        assert!(!RouteSourceSelector::Nodes(vec!["!peer".into()]).matches("peer", true));
        assert!(RouteSourceSelector::Nodes(vec!["!peer".into()]).matches("other", false));
        assert!(!RouteSourceSelector::Keyword("unknown".into()).matches("peer", true));
    }

    #[test]
    fn omitted_listen_derives_both_address_families() {
        let mut configured = config();
        configured.listen = None;
        assert_eq!(
            configured.listen_endpoint().unwrap(),
            (CarrierProtocol::Quic, "0.0.0.0:0".parse().unwrap())
        );
        configured.peers.get_mut("b").unwrap().endpoints =
            vec![endpoint("quic://[2001:db8::2]:4434")];
        assert_eq!(
            configured.listen_endpoint().unwrap(),
            (CarrierProtocol::Quic, "[::]:0".parse().unwrap())
        );
    }

    #[test]
    fn validation_covers_remaining_basic_rejection_edges() {
        let mut invalid = config();
        invalid.id.clear();
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.tun.addresses.clear();
        assert!(invalid.validate().is_err());
        let mut invalid = config();
        invalid.tun.mtu = 575;
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.fake_ip =
            Some(serde_yaml::from_str("listen: 127.0.0.1:0\nupstream_dns: [1.1.1.1]\n").unwrap());
        assert!(invalid.validate().is_err());
        let mut invalid = config();
        let mut fake: FakeIpConfig =
            serde_yaml::from_str("listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\n").unwrap();
        fake.upstream_dns.clear();
        invalid.fake_ip = Some(fake);
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.peers.get_mut("b").unwrap().upstream_dns = Some(Vec::new());
        assert!(invalid.validate().is_err());
        let mut invalid = config();
        invalid.peers.get_mut("b").unwrap().paths[0].override_upstream_dns = Some(Vec::new());
        invalid.fake_ip = Some(
            serde_yaml::from_str(
                "listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true\n",
            )
            .unwrap(),
        );
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.allowed_routes.push(AllowedRoute {
            allow: vec!["0.0.0.0/0".parse().unwrap()],
            deny: Vec::new(),
            r#for: RouteSourceSelector::Nodes(Vec::new()),
        });
        assert!(invalid.validate().is_err());
        let mut invalid = config();
        invalid.allowed_local_ports.push(AllowedLocalPort {
            allow: vec!["tcp".parse().unwrap()],
            deny: Vec::new(),
            r#for: RouteSourceSelector::Keyword("bad".into()),
        });
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.peers.get_mut("b").unwrap().paths[0].path =
            vec!["a".into(), "b".into(), "b".into()];
        assert!(invalid.validate().is_err());
        let mut invalid = config();
        invalid.peers.get_mut("b").unwrap().paths[0].path =
            vec!["a".into(), "missing".into(), "b".into()];
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn any_inc_unknown_matches_both_source_classes() {
        let selector = RouteSourceSelector::Keyword("any_inc_unknown".into());
        assert!(selector.matches("known", true));
        assert!(selector.matches("unknown", false));
    }

    #[test]
    fn identity_accepts_inline_key_or_path_but_not_both() {
        let key = identity::encode_secret(&identity::generate());
        let mut configured = config();
        configured.identity_key_path = None;
        configured.identity_key = Some(key);
        assert!(configured.validate().is_ok());
        assert!(configured.load_identity().is_ok());

        configured.identity_key_path = Some("/tmp/a.key".into());
        assert!(configured.validate().is_err());
    }

    #[test]
    fn identity_can_be_loaded_from_environment_with_priority_over_config() {
        let env_key = identity::generate();
        let env_secret = identity::encode_secret(&env_key);
        let mut configured = config();
        configured.identity_key_path = None;
        configured.identity_key = Some(identity::encode_secret(&identity::generate()));

        assert_eq!(
            configured
                .load_identity_with_env(Some(env_secret.expose()))
                .unwrap()
                .verifying_key(),
            env_key.verifying_key()
        );
    }

    #[test]
    fn identity_environment_source_is_required_when_config_has_no_key() {
        let mut configured = config();
        configured.identity_key = None;
        configured.identity_key_path = None;
        assert!(configured.load_identity_with_env(None).is_err());
    }

    #[test]
    fn listener_requires_a_supported_protocol() {
        for listen in ["listen: 127.0.0.1:4433", "listen: tcp://127.0.0.1:4433"] {
            let error = config_where(LISTEN, listen).unwrap_err();
            assert!(
                error.to_string().contains("listen must use quicfull://"),
                "{error}"
            );
        }
        let error = config_where(LISTEN, "listen: quic://not-an-address").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("listen has an invalid QUIC address")
        );
        assert!(config_where(LISTEN, "listen: quicfull://[::1]:4433").is_ok());
    }

    #[test]
    fn outbound_only_node_derives_its_carrier_from_connect_to() {
        let configured = config_where(&format!("{LISTEN}\n"), "").unwrap();
        assert!(configured.listen.is_none());
        assert_eq!(
            configured.listen_endpoint().unwrap().1,
            "0.0.0.0:0".parse().unwrap()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn outbound_only_fake_tcp_node_uses_an_ipv6_bind_for_an_ipv6_peer() {
        let mut configured = config();
        configured.listen = None;
        configured.connect_to = vec!["b".into()];
        configured.peers.get_mut("b").unwrap().endpoints =
            vec![endpoint("quic-faketcp://[2001:db8::2]:4434")];
        assert_eq!(
            configured.listen_endpoint().unwrap(),
            (CarrierProtocol::QuicFakeTcp, "[::]:0".parse().unwrap())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fake_tcp_allows_mixed_carriers_but_rejects_unsupported_settings() {
        let mut configured = config();
        configured.listen = Some("quic-faketcp://127.0.0.1:4433".parse().unwrap());
        configured.peers.get_mut("b").unwrap().endpoints =
            vec![endpoint("quicfull://127.0.0.1:4434")];
        assert!(configured.validate().is_ok());

        configured.fwmark = Some(1);
        assert!(configured.validate().is_ok());
        configured.carrier_interface = Some("eth0".into());
        assert!(configured.validate().is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn fake_tcp_carriers_are_rejected_outside_linux() {
        let error = config_where(LISTEN, "listen: quic-faketcp://127.0.0.1:4433").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("quicp is supported only on Linux")
        );

        let mut configured = config();
        configured.peers.get_mut("b").unwrap().endpoints =
            vec![endpoint("quicfull-faketcp://127.0.0.1:4434")];
        let error = configured.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("quicp is supported only on Linux")
        );
    }

    #[test]
    fn node_id_cannot_escape_the_default_socket_directory() {
        let mut configured = config();
        configured.id = "../other".into();
        assert!(configured.validate().is_err());
    }

    #[test]
    fn fwmark_is_an_optional_node_setting() {
        let mut configured = config();
        assert!(configured.managed_routes);
        configured.fwmark = Some(0x42);
        assert!(configured.validate().is_ok());
    }

    #[test]
    fn managed_routes_can_be_disabled_for_external_policy_routing() {
        let configured = parse(&format!("{NODE}managed_routes: false\n")).unwrap();
        assert!(!configured.managed_routes);
    }

    #[test]
    fn tun_can_be_explicitly_disabled_for_a_relay() {
        let yaml = r#"
id: relay
identity_key_path: /tmp/relay.key
listen: quic://127.0.0.1:4433
tun: {enabled: false}
"#;
        let configured = parse(yaml).unwrap();
        assert!(!configured.tun.enabled);
        assert!(configured.tun.addresses.is_empty());

        let mut invalid = configured.clone();
        invalid.allowed_routes.push(AllowedRoute {
            allow: vec!["0.0.0.0/0".parse().unwrap()],
            deny: Vec::new(),
            r#for: RouteSourceSelector::Keyword("any_known".into()),
        });
        assert!(invalid.validate().is_err());

        let mut invalid_hook = configured;
        invalid_hook.post_up = Some(vec!["true".into()].into());
        assert!(invalid_hook.validate().is_err());
    }

    #[test]
    fn local_tun_routes_remain_internal_but_are_not_host_routes() {
        let mut configured = config_where(
            "routes: [{ip_cidr: 10.64.0.2/32, priority: 100}]",
            "routes: [{ip_cidr: 10.64.0.2/32}, {ip_cidr: 8.8.8.8/32}, {ip_cidr: 10.64.0.0/16}]",
        )
        .unwrap();
        configured.tun.addresses = vec!["10.64.0.1/24".parse().unwrap()];

        assert_eq!(configured.route_imports().len(), 3);
        let managed = configured.managed_route_imports();
        assert_eq!(managed.len(), 2);
        assert!(
            managed
                .iter()
                .any(|route| route.prefix == "8.8.8.8/32".parse::<IpNet>().unwrap())
        );
        assert!(
            managed
                .iter()
                .any(|route| route.prefix == "10.64.0.0/16".parse::<IpNet>().unwrap())
        );
    }

    #[test]
    fn parses_all_rfc14_carriers_and_allows_mixed_peer_endpoints() {
        let schemes = [
            ("quic://127.0.0.1:1", CarrierProtocol::Quic),
            ("quicfull://127.0.0.1:1", CarrierProtocol::QuicFull),
            ("quic-faketcp://127.0.0.1:1", CarrierProtocol::QuicFakeTcp),
            (
                "quicfull-faketcp://127.0.0.1:1",
                CarrierProtocol::QuicFullFakeTcp,
            ),
        ];
        for (value, protocol) in schemes {
            let parsed = endpoint(value);
            assert_eq!(parsed.protocol, protocol);
            assert_eq!(
                parsed.protocol.is_bare_udp(),
                matches!(
                    protocol,
                    CarrierProtocol::Quic | CarrierProtocol::QuicFakeTcp
                )
            );
            assert_eq!(
                parsed.protocol.is_fake_tcp(),
                matches!(
                    protocol,
                    CarrierProtocol::QuicFakeTcp | CarrierProtocol::QuicFullFakeTcp
                )
            );
        }
        assert!(CarrierEndpoint::parse("quicp://127.0.0.1:1", "endpoint").is_err());
        let mut configured = config();
        configured.listen = Some("quicfull://127.0.0.1:4433".parse().unwrap());
        configured.peers.get_mut("b").unwrap().endpoints = vec![endpoint("quic://127.0.0.1:4434")];
        #[cfg(target_os = "linux")]
        configured
            .peers
            .get_mut("b")
            .unwrap()
            .endpoints
            .push(endpoint("quicfull-faketcp://127.0.0.1:4435"));
        assert!(configured.has_bare_carrier());
        assert!(configured.has_full_quic_carrier());
        assert!(configured.validate().is_ok());
    }

    #[test]
    fn carrier_detection_covers_bare_only_and_full_only_configs() {
        let mut bare = config();
        bare.listen = Some("quic://127.0.0.1:4433".parse().unwrap());
        bare.peers.get_mut("b").unwrap().endpoints = vec![endpoint("quic://127.0.0.1:4434")];
        assert!(bare.has_bare_carrier());
        assert!(!bare.has_full_quic_carrier());

        let mut full = config();
        full.listen = Some("quicfull://127.0.0.1:4433".parse().unwrap());
        full.peers.get_mut("b").unwrap().endpoints = vec![endpoint("quicfull://127.0.0.1:4434")];
        assert!(!full.has_bare_carrier());
        assert!(full.has_full_quic_carrier());
    }

    #[test]
    fn omitted_listen_without_connect_to_endpoint_is_rejected() {
        let mut configured = config();
        configured.listen = None;
        configured.connect_to.clear();
        assert!(configured.listen_endpoint().is_err());
        assert!(configured.validate().is_err());
    }

    #[test]
    fn route_source_selector_defaults_to_empty_nodes() {
        assert_eq!(
            RouteSourceSelector::default(),
            RouteSourceSelector::Nodes(Vec::new())
        );
    }

    #[test]
    fn source_selector_rejects_bare_negation_nodes() {
        let mut configured = config();
        configured.allowed_routes.push(AllowedRoute {
            allow: vec!["192.0.2.0/24".parse().unwrap()],
            deny: Vec::new(),
            r#for: RouteSourceSelector::Nodes(vec!["!".into()]),
        });
        assert!(configured.validate().is_err());

        let mut configured = config();
        configured.allowed_routes.push(AllowedRoute {
            allow: vec!["192.0.2.0/24".parse().unwrap()],
            deny: Vec::new(),
            r#for: RouteSourceSelector::Nodes(vec!["!peer".into(), "!".into()]),
        });
        assert!(configured.validate().is_err());
    }

    #[test]
    fn fake_ip_validation_rejects_bad_ttl_pools_and_overlaps() {
        let base = "listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true\n";

        let mut configured = config();
        let mut fake: FakeIpConfig = serde_yaml::from_str(base).unwrap();
        fake.min_cache_ttl_secs = 0;
        configured.fake_ip = Some(fake);
        assert!(configured.validate().is_err());

        let mut configured = config();
        let mut fake: FakeIpConfig = serde_yaml::from_str(base).unwrap();
        fake.min_cache_ttl_secs = 100;
        fake.max_cache_ttl_secs = 50;
        configured.fake_ip = Some(fake);
        assert!(configured.validate().is_err());

        let mut configured = config();
        let mut fake: FakeIpConfig = serde_yaml::from_str(base).unwrap();
        fake.ipv4_pool = "2001:db8::/32".parse().unwrap();
        configured.fake_ip = Some(fake);
        assert!(configured.validate().is_err());

        let mut configured = config();
        let mut fake: FakeIpConfig = serde_yaml::from_str(base).unwrap();
        fake.ipv4_pool = "10.0.0.0/8".parse().unwrap();
        configured.fake_ip = Some(fake);
        assert!(configured.validate().is_err());
    }

    #[test]
    fn peer_fake_tcp_endpoint_rejects_carrier_interface() {
        let mut configured = config();
        configured.peers.get_mut("b").unwrap().endpoints =
            vec![endpoint("quic-faketcp://127.0.0.1:4434")];
        configured.carrier_interface = Some("eth0".into());
        assert!(configured.validate().is_err());
    }

    #[test]
    fn missing_identity_sources_are_rejected() {
        let mut configured = config();
        configured.identity_key = None;
        configured.identity_key_path = None;
        assert!(configured.validate().is_err());
    }

    #[test]
    fn direct_requires_tun_enabled() {
        let key = key();
        let yaml = format!(
            "id: a\nidentity_key_path: /tmp/a.key\nlisten: quic://127.0.0.1:4433\ntun: {{name: tinea, enabled: false}}\ndirect:\n  fallback: false\n  dscp: 46\n  conntrack_zone: 32123\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n"
        );
        assert!(parse(&yaml).is_err());
    }

    #[test]
    fn allowed_port_requires_nonempty_allow_list() {
        let mut configured = config();
        configured.allowed_local_ports.push(AllowedLocalPort {
            allow: Vec::new(),
            deny: Vec::new(),
            r#for: RouteSourceSelector::Nodes(Vec::new()),
        });
        assert!(configured.validate().is_err());
    }

    #[test]
    fn upstream_dns_empty_with_fake_ip_enabled_is_rejected() {
        let mut configured = config();
        configured.fake_ip = Some(
            serde_yaml::from_str(
                "listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true\n",
            )
            .unwrap(),
        );
        configured.peers.get_mut("b").unwrap().upstream_dns = Some(Vec::new());
        assert!(configured.validate().is_err());
    }

    #[test]
    fn upstream_dns_for_unknown_destination_is_empty() {
        let configured = config();
        assert!(
            configured
                .upstream_dns_for_wire(&crate::test_support::directory(&configured), "unknown", &[])
                .is_empty()
        );
    }

    #[test]
    fn managed_route_imports_include_override_and_direct_prefixes() {
        let configured = with_overrides("[{ip_cidr: 192.0.2.0/24, priority: 80}]").unwrap();
        let prefixes: Vec<IpNet> = configured
            .managed_route_imports()
            .iter()
            .map(|route| route.prefix)
            .collect();
        assert!(prefixes.contains(&"192.0.2.0/24".parse().unwrap()));

        let configured = convert(
            &config_yaml().replace(
                "connect_to: [b]\n",
                "connect_to: [b]\ndirect: {dscp: 46, conntrack_zone: 32123, routes: [{ip_cidr: 198.51.100.0/24, priority: 70}]}\n",
            ),
            Path::new("."),
        )
        .unwrap();
        let prefixes: Vec<IpNet> = configured
            .managed_route_imports()
            .iter()
            .map(|route| route.prefix)
            .collect();
        assert!(prefixes.contains(&"198.51.100.0/24".parse().unwrap()));
    }

    #[test]
    fn override_prefixes_expand_ip_cidr_site_sets() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("cidrs.txt"),
            "ip-cidr:192.0.2.0/24\nip-cidr:198.51.100.0/24\n",
        )
        .unwrap();
        let yaml = config_yaml().replace(
            "override_routes: []",
            "override_routes: [{site_set: ./cidrs.txt, priority: 80}]",
        );
        let configured = Config::parse(&yaml, dir.path()).unwrap();
        let prefixes = configured.override_route_prefixes();
        assert!(prefixes.contains(&"192.0.2.0/24".parse().unwrap()));
        assert!(prefixes.contains(&"198.51.100.0/24".parse().unwrap()));
    }

    #[test]
    fn domain_site_ids_include_path_overrides_and_direct_routes() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("domains.txt"),
            "example.test\nexample.org\n",
        )
        .unwrap();
        let yaml = config_yaml()
            .replace(
                "routes: [{ip_cidr: 10.64.0.2/32, priority: 100}]",
                "routes: []",
            )
            .replace(
                "override_routes: []",
                "override_routes: [{site_set: ./domains.txt, priority: 80}]",
            )
            .replace("connect_to: [b]\n", &format!("connect_to: [b]\n{FAKE_IP}"));
        let configured = Config::parse(&yaml, dir.path()).unwrap();
        assert_eq!(configured.domain_site_ids().len(), 1);

        let configured = convert(
            &yaml.replace(
                "connect_to: [b]\n",
                "connect_to: [b]\ndirect: {dscp: 46, conntrack_zone: 32123, routes: [{site_set: ./domains.txt, priority: 60}]}\n",
            ),
            dir.path(),
        )
        .unwrap();
        assert_eq!(configured.direct_domain_routes().len(), 1);
        assert_eq!(configured.domain_site_ids().len(), 1);
    }

    #[test]
    fn effective_domain_imports_apply_active_lease_overrides() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("domains.txt"), "example.test\n").unwrap();
        let yaml = config_yaml()
            .replace(
                "override_routes: []",
                "override_routes: [{site_set: ./domains.txt, priority: 80}]",
            )
            .replace("connect_to: [b]\n", &format!("connect_to: [b]\n{FAKE_IP}"));
        let configured = Config::parse(&yaml, dir.path()).unwrap();
        let set = path_overrides(&configured)[0].selector().unwrap().set;

        // The override is not in the peer route table, so it becomes a
        // candidate only through the override branch.
        let imports = configured.effective_domain_route_imports_for_active_leases(&HashMap::from(
            [("b".into(), path_overrides(&configured))],
        ));
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].set_id, set);
        assert_eq!(imports[0].candidates[0].priority, 80);

        // An override that mirrors an existing peer route applies its
        // priority to the peer-route candidate and is skipped in the
        // override-only branch.
        let configured = Config::parse(
            &yaml.replace(
                "routes: [{ip_cidr: 10.64.0.2/32, priority: 100}]",
                "routes: [{site_set: ./domains.txt, priority: 90}]",
            ),
            dir.path(),
        )
        .unwrap();
        let imports = configured.effective_domain_route_imports_for_active_leases(&HashMap::from(
            [("b".into(), path_overrides(&configured))],
        ));
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].candidates.len(), 1);
        assert_eq!(imports[0].candidates[0].priority, 80);
    }

    #[test]
    fn effective_domain_imports_skip_non_domain_overrides() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("domains.txt"), "example.test\n").unwrap();
        fs::write(dir.path().join("cidrs.txt"), "ip-cidr:192.0.2.0/24\n").unwrap();
        let yaml = config_yaml()
            .replace(
                "routes: [{ip_cidr: 10.64.0.2/32, priority: 100}]",
                "routes: [{site_set: ./domains.txt, priority: 90}]",
            )
            .replace(
                "override_routes: []",
                "override_routes: [{site_set: ./cidrs.txt, priority: 20}]",
            )
            .replace("connect_to: [b]\n", &format!("connect_to: [b]\n{FAKE_IP}"));
        let configured = Config::parse(&yaml, dir.path()).unwrap();

        let imports = configured.effective_domain_route_imports_for_active_leases(&HashMap::from(
            [("b".into(), path_overrides(&configured))],
        ));
        // Only the peer route's domain set remains, at its base priority.
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].candidates[0].priority, 90);
    }

    #[test]
    fn peer_route_site_set_load_failure_propagates() {
        let dir = tempfile::tempdir().unwrap();
        let key = key();
        let yaml = format!(
            "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n    routes: [{{site_set: ./missing.txt, priority: 90}}]\n"
        );
        fs::write(dir.path().join("node.yaml"), yaml).unwrap();
        let error = Config::load(dir.path().join("node.yaml")).unwrap_err();
        assert!(error.to_string().contains("missing.txt"));
    }

    #[test]
    fn config_load_reports_io_and_yaml_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = Config::load(dir.path().join("missing.yaml")).unwrap_err();
        assert!(matches!(missing, ConfigError::Io(_)));

        fs::write(dir.path().join("bad.yaml"), "id: [unclosed\n").unwrap();
        let invalid = Config::load(dir.path().join("bad.yaml")).unwrap_err();
        assert!(matches!(invalid, ConfigError::Yaml(_)));
    }

    #[test]
    fn status_socket_defaults_to_the_platform_dir_and_honors_overrides() {
        let mut configured = config();
        if cfg!(target_os = "linux") {
            assert_eq!(Config::default_status_socket_dir(), "/run/tinect");
        } else {
            assert_eq!(Config::default_status_socket_dir(), "/var/run/tinect");
        }
        assert_eq!(
            Config::default_status_socket("node"),
            format!("{}/node.sock", Config::default_status_socket_dir())
        );
        assert_eq!(
            configured.status_socket(),
            Config::default_status_socket("a")
        );
        configured.runtime.status_socket = Some("/tmp/custom.sock".into());
        assert_eq!(configured.status_socket(), "/tmp/custom.sock");
    }

    #[test]
    fn nft_target_rejects_identifier_edge_cases() {
        for prefix in [
            String::new(),
            "table:1starts-with-digit".into(),
            format!("table:{}", "a".repeat(256)),
        ] {
            let section = NftHealthySetConfig {
                prefix: Some(prefix.clone()),
                ..Default::default()
            };
            assert!(section.targets().is_err(), "{prefix}");
        }
    }

    #[test]
    fn nft_derived_family_names_are_revalidated() {
        // A 255-byte prefix name is valid on its own, but the derived `_v4`
        // name exceeds the nft identifier limit.
        let section = NftHealthySetConfig {
            prefix: Some(format!("table:{}", "a".repeat(255))),
            ..Default::default()
        };
        let error = section.targets().unwrap_err();
        assert!(error.to_string().contains("derived v4 nft set"));
    }

    #[test]
    fn validation_rejects_additional_boundary_values() {
        let mut invalid = config();
        invalid.id = "a\0b".into();
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.tun.mtu = 9001;
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.link_health.keepalive_secs = 0;
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.runtime.shutdown_timeout_secs = 61;
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.post_up = Some(LifecycleCommands::from(Vec::new()));
        assert!(invalid.validate().is_err());

        let mut invalid = config();
        invalid.allowed_local_ports.push(AllowedLocalPort {
            allow: vec!["tcp".parse().unwrap()],
            deny: Vec::new(),
            r#for: RouteSourceSelector::Nodes(Vec::new()),
        });
        assert!(invalid.validate().is_err());

        assert!(!config().peers["b"].allows_relay());
        let commands = LifecycleCommands::from(vec!["echo ready".to_string()]);
        assert_eq!(commands.as_slice(), ["echo ready".to_string()].as_slice());
    }

    #[test]
    fn fake_ip_pools_must_match_their_family_and_mixed_family_tun_is_allowed() {
        let base = "listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\n";

        let mut configured = config();
        let mut fake: FakeIpConfig = serde_yaml::from_str(base).unwrap();
        fake.ipv6_pool = "10.99.0.0/16".parse().unwrap();
        configured.fake_ip = Some(fake);
        assert!(configured.validate().is_err());

        // A v6 TUN address never overlaps the v4 FakeIP pool.
        let mut configured = config();
        configured.tun.addresses = vec![
            "10.64.0.1/32".parse().unwrap(),
            "fd00::1/128".parse().unwrap(),
        ];
        configured.fake_ip = Some(serde_yaml::from_str(base).unwrap());
        configured.validate().unwrap();
    }

    #[test]
    fn path_override_and_direct_domain_routes_require_fake_ip() {
        let error = with_overrides("[{domain: example.test, priority: 80}]").unwrap_err();
        assert!(error.to_string().contains("require fake_ip"));

        let error = config_where(
            "connect_to: [b]\n",
            "connect_to: [b]\ndirect: {dscp: 46, conntrack_zone: 32123, routes: [{domain: example.test, priority: 60}]}\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("require fake_ip"));
    }

    #[test]
    fn path_upstream_dns_override_requires_fake_ip() {
        let mut configured = config();
        configured.peers.get_mut("b").unwrap().paths[0].override_upstream_dns =
            Some(serde_yaml::from_str("[8.8.8.8]\n").unwrap());
        let error = configured.validate().unwrap_err();
        assert!(error.to_string().contains("require fake_ip"));
    }

    #[test]
    fn disabled_tun_rejects_local_ports_and_peer_routes() {
        let key = key();
        let yaml = format!(
            "id: a\nidentity_key_path: /tmp/a.key\nlisten: quic://127.0.0.1:4433\ntun: {{enabled: false}}\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n"
        );
        let mut configured = parse(&yaml).unwrap();

        configured.allowed_local_ports.push(AllowedLocalPort {
            allow: vec!["tcp".parse().unwrap()],
            deny: Vec::new(),
            r#for: RouteSourceSelector::Keyword("any_known".into()),
        });
        assert!(configured.validate().is_err());

        let error = parse(&format!("{yaml}    routes: [{{ip_cidr: 10.0.0.0/8}}]\n")).unwrap_err();
        assert!(error.to_string().contains("require tun.enabled"));
    }

    #[test]
    fn route_imports_group_candidates_and_merge_duplicate_priorities() {
        let configured = parse(&format!(
            "{NODE}peers:\n  b:\n    public_key: {}\n    endpoints: []\n    routes:\n      - {{ip_cidr: 10.64.0.2/32, priority: 100}}\n      - {{ip_cidr: 10.64.0.2/32, priority: 50}}\n  c:\n    public_key: {}\n    endpoints: []\n    routes: [{{ip_cidr: 10.64.0.2/32, priority: 70}}]\n",
            key(),
            key()
        ))
        .unwrap();

        // A second route for the same prefix from the same node keeps the
        // best (numerically highest) priority.
        let imports = configured.route_imports();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].candidates.len(), 2);
        let candidate_b = imports[0]
            .candidates
            .iter()
            .find(|candidate| candidate.node == "b")
            .unwrap();
        assert_eq!(candidate_b.priority, 100);

        // IP-only configurations have no domain or direct route views.
        assert!(configured.domain_route_imports().is_empty());
        assert!(configured.direct_prefix_routes().is_empty());
        assert!(configured.direct_domain_routes().is_empty());
    }

    #[test]
    fn circuit_destinations_cover_paths_policies_and_ip_and_domain_routes() {
        let dir = tempfile::tempdir().unwrap();
        let (path_key, ip_key, domain_key, idle_key) = (key(), key(), key(), key());
        fs::write(
            dir.path().join("node.yaml"),
            format!(
                "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\n{FAKE_IP}peers:\n  path-exit:\n    public_key: {path_key}\n    endpoints: []\n    paths: [{{path: [a, path-exit]}}]\n  ip-exit:\n    public_key: {ip_key}\n    endpoints: []\n    routes: [{{ip_cidr: 198.51.100.0/24, priority: 80}}]\n  domain-exit:\n    public_key: {domain_key}\n    endpoints: []\n    routes: [{{domain: example.test, priority: 100}}]\n  idle:\n    public_key: {idle_key}\n    endpoints: []\n"
            ),
        )
        .unwrap();
        let mut configured = Config::load(dir.path().join("node.yaml")).unwrap();
        configured
            .path_policies
            .insert("policy-exit".into(), Default::default());

        assert_eq!(
            configured.circuit_destinations(),
            BTreeSet::from(
                ["domain-exit", "ip-exit", "path-exit", "policy-exit"].map(String::from)
            )
        );
    }

    #[test]
    fn managed_route_imports_include_fake_ip_pools_exactly_once() {
        let fake_ip = "fake_ip:\n  listen: 127.0.0.1:5354\n  upstream_dns: [1.1.1.1]\n";
        let mut configured =
            config_where("connect_to: [b]\n", &format!("connect_to: [b]\n{fake_ip}")).unwrap();
        let fake = configured.fake_ip.clone().unwrap();

        let prefixes: Vec<IpNet> = configured
            .managed_route_imports()
            .iter()
            .map(|route| route.prefix)
            .collect();
        assert!(prefixes.contains(&fake.ipv4_pool));
        assert!(prefixes.contains(&fake.ipv6_pool));

        // disable_ipv6 drops the v6 pool from the host routing plan.
        configured.fake_ip.as_mut().unwrap().disable_ipv6 = true;
        let prefixes: Vec<IpNet> = configured
            .managed_route_imports()
            .iter()
            .map(|route| route.prefix)
            .collect();
        assert!(!prefixes.contains(&fake.ipv6_pool));

        // A pool already contributed by a peer route is not duplicated.
        let mut configured = config_where(
            "routes: [{ip_cidr: 10.64.0.2/32, priority: 100}]",
            &format!(
                "routes: [{{ip_cidr: 10.64.0.2/32}}, {{ip_cidr: {}, priority: 90}}]",
                fake.ipv4_pool
            ),
        )
        .unwrap();
        configured.fake_ip = Some(fake.clone());
        let matching: Vec<_> = configured
            .managed_route_imports()
            .into_iter()
            .filter(|route| route.prefix == fake.ipv4_pool)
            .collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0].candidates.len(), 1);
    }

    #[test]
    fn override_route_prefixes_skip_priority_zero_overrides() {
        let configured = with_overrides(
            "[{ip_cidr: 192.0.2.0/24, priority: 0}, {ip_cidr: 198.51.100.0/24, priority: 80}]",
        )
        .unwrap();
        assert_eq!(
            configured.override_route_prefixes(),
            vec!["198.51.100.0/24".parse::<IpNet>().unwrap()]
        );
    }

    #[test]
    fn wire_lookups_require_an_exact_identity_path_match() {
        let mut configured = with_overrides("[{ip_cidr: 10.64.0.2/32, priority: 75}]").unwrap();
        configured.identity_key_path = None;
        configured.identity_key = Some(identity::encode_secret(&identity::generate()));
        configured.fake_ip = Some(
            serde_yaml::from_str(
                "listen: 127.0.0.1:5354\nupstream_dns: [1.1.1.1]\ndisable_ipv6: true\n",
            )
            .unwrap(),
        );
        let local = crate::test_support::directory(&configured).local();
        let peer = configured.peer_identity("b").unwrap();

        // Length mismatch and first-hop identity mismatch both miss.
        assert!(
            configured
                .route_overrides_for_wire(
                    &crate::test_support::directory(&configured),
                    "b",
                    std::slice::from_ref(&peer)
                )
                .is_empty()
        );
        assert!(
            configured
                .route_overrides_for_wire(
                    &crate::test_support::directory(&configured),
                    "b",
                    &[node("deadbeef"), peer]
                )
                .is_empty()
        );
        assert_eq!(
            configured
                .route_overrides_for_wire(
                    &crate::test_support::directory(&configured),
                    "b",
                    &[local, peer]
                )
                .len(),
            1
        );

        // upstream_dns falls back to the global FakeIP list when the wire
        // path matches no configured manual path.
        let upstream = configured.upstream_dns_for_wire(
            &crate::test_support::directory(&configured),
            "b",
            &[peer],
        );
        assert_eq!(upstream[0].socket_addr(), "1.1.1.1:53".parse().unwrap());
    }

    #[test]
    fn omitted_listen_with_hostname_peer_binds_the_ipv4_wildcard() {
        let mut configured = config();
        configured.listen = None;
        configured.peers.get_mut("b").unwrap().endpoints =
            vec![endpoint("quic://peer.example:4434")];
        assert_eq!(
            configured.listen_endpoint().unwrap(),
            (CarrierProtocol::Quic, "0.0.0.0:0".parse().unwrap())
        );
        configured.validate().unwrap();
    }

    #[test]
    fn direct_and_override_site_set_load_failures_propagate() {
        let key = key();
        let yamls = [
            format!(
                "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\ndirect:\n  fallback: false\n  dscp: 46\n  conntrack_zone: 32123\n  routes: [{{site_set: ./missing.txt, priority: 60}}]\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n"
            ),
            format!(
                "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\npeers:\n  b:\n    public_key: {key}\n    endpoints: []\n    paths:\n      - path: [a, b]\n        override_routes: [{{site_set: ./missing.txt, priority: 60}}]\n"
            ),
        ];
        for yaml in yamls {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join("node.yaml"), yaml).unwrap();
            let error = Config::load(dir.path().join("node.yaml")).unwrap_err();
            assert!(error.to_string().contains("missing.txt"));
        }
    }

    #[test]
    fn identical_path_overrides_share_one_set() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("cidrs.txt"),
            "ip-cidr:192.0.2.0/24\nip-cidr:198.51.100.0/24\n",
        )
        .unwrap();
        let (key_b, key_c, key_d) = (key(), key(), key());
        let yaml = format!(
            "id: a\nidentity_key_path: node.key\nlisten: quic://127.0.0.1:1\ntun: {{name: tinea, addresses: [10.64.0.1/32]}}\npeers:\n  b:\n    public_key: {key_b}\n    endpoints: []\n    paths:\n      - path: [a, b]\n        override_routes: [{{site_set: ./cidrs.txt, priority: 80}}]\n  c:\n    public_key: {key_c}\n    endpoints: []\n    paths:\n      - path: [a, c]\n        override_routes: [{{site_set: ./cidrs.txt, priority: 80}}]\n  d:\n    public_key: {key_d}\n    endpoints: []\n    paths:\n      - path: [a, d]\n        override_routes: [{{priority_delta: -10}}]\n"
        );
        fs::write(dir.path().join("node.yaml"), yaml).unwrap();
        let configured = Config::load(dir.path().join("node.yaml")).unwrap();

        let override_b = &configured.peers["b"].paths[0].override_routes[0];
        let override_c = &configured.peers["c"].paths[0].override_routes[0];
        assert_eq!(override_b, override_c);
        assert_eq!(override_b.priority_for(100), Some(80));

        let override_d = &configured.peers["d"].paths[0].override_routes[0];
        assert_eq!(
            override_d,
            &RouteOverride::Wildcard(OverridePriority::Delta(-10))
        );
        assert_eq!(override_d.priority_for(100), Some(90));
    }

    #[test]
    fn config_errors_name_the_offending_field() {
        let endpoints = "endpoints: [quic://127.0.0.1:4434]";
        for (from, to, message) in [
            (
                endpoints,
                "endpoints: ['garbage://127.0.0.1:4434']",
                "configuration error: peers.b.endpoints[0] must use quicfull://, quic://, quicfull-faketcp:// or quic-faketcp://, got garbage://127.0.0.1:4434",
            ),
            (
                endpoints,
                "endpoints: ['quic://']",
                "configuration error: peers.b.endpoints[0] has an empty address",
            ),
            (
                endpoints,
                "endpoints: ['quic://2001:db8::1:443']",
                "configuration error: peers.b.endpoints[0] has an invalid address",
            ),
            (
                LISTEN,
                "listen: tcp://127.0.0.1:4433",
                "configuration error: listen must use quicfull://, quic://, quicfull-faketcp:// or quic-faketcp://, got tcp://127.0.0.1:4433",
            ),
            (
                LISTEN,
                "listen: quic://not-an-address",
                "configuration error: listen has an invalid QUIC address",
            ),
            (&format!("{LISTEN}\n"), "", ""),
            (
                "connect_to: [b]\n",
                "nft_healthy_set: {prefix: missing-separator}\n",
                "configuration error: nft_healthy_set.prefix must use exactly one non-empty <table>:<set> value",
            ),
        ] {
            let result = config_where(from, to);
            if message.is_empty() {
                result.unwrap();
            } else {
                let error = result.unwrap_err().to_string();
                assert!(error.starts_with(message), "{error}");
            }
        }

        let key = key();
        for (peers, message) in [
            (
                format!("  b:\n    public_key: ' {key} '\n    endpoints: []\n"),
                "configuration error: peers.b.public_key must use canonical base64-no-pad encoding",
            ),
            (
                "  b:\n    public_key: not-a-canonical-key\n    endpoints: []\n".to_owned(),
                "configuration error: peers.b.public_key: ",
            ),
            (
                format!(
                    "  b:\n    public_key: {key}\n    endpoints: []\n  c:\n    public_key: {key}\n    endpoints: []\n"
                ),
                "configuration error: peers.c.public_key duplicates another configured peer identity",
            ),
        ] {
            let error = parse(&format!("{NODE}peers:\n{peers}"))
                .unwrap_err()
                .to_string();
            assert!(error.starts_with(message), "{error}");
        }
    }

    #[test]
    fn route_override_errors_name_the_ambiguous_form() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("s.txt"), "ip-cidr:192.0.2.0/24\n").unwrap();
        for (overrides, message) in [
            (
                "[{ip_cidr: 192.0.2.0/24, priority_delta: 1}]",
                "override route with a selector must use priority",
            ),
            (
                "[{ip_cidr: 192.0.2.0/24, priority: 1, priority_delta: 1}]",
                "override route must specify exactly one of priority or priority_delta",
            ),
            (
                "[{ip_cidr: 192.0.2.0/24}]",
                "override route must specify exactly one of priority or priority_delta",
            ),
            (
                "[{ip_cidr: 192.0.2.0/24, domain: example.test, priority: 1}]",
                "override route must use at most one selector",
            ),
            (
                "[{priority: 1}, {ip_cidr: 192.0.2.0/24, priority: 1}]",
                "cannot combine wildcard and prefix override routes",
            ),
            (
                "[{priority_delta: 1}, {priority_delta: 2}]",
                "cannot combine wildcard and prefix override routes",
            ),
            (
                "[{domain: example.test, priority: 1}, {domain: example.test, priority: 2}]",
                "repeats override selector domain:example.test",
            ),
            (
                "[{site_set: ./s.txt, priority: 1}, {site_set: ./s.txt, priority: 2}]",
                "repeats override selector site_set:./s.txt",
            ),
        ] {
            let yaml = config_yaml()
                .replace(
                    "override_routes: []",
                    &format!("override_routes: {overrides}"),
                )
                .replace("connect_to: [b]\n", &format!("connect_to: [b]\n{FAKE_IP}"));
            let error = load_in(dir.path(), &yaml).unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("configuration error: path to b {message}")),
                "{overrides}: {error}"
            );
        }
    }

    #[test]
    fn ip_cidr_selectors_resolve_to_their_network() {
        let dir = tempfile::tempdir().unwrap();
        let configured = load_in(
            dir.path(),
            &config_yaml().replace(ROUTES, "routes: [{ip_cidr: 192.0.2.1/24}]"),
        )
        .unwrap();
        let route = &configured.peers["b"].routes[0];
        assert_eq!(route.priority, 100);
        assert_eq!(route.selector.source.to_string(), "ip_cidr:192.0.2.1/24");
        assert_eq!(
            configured.route_imports()[0].prefix,
            "192.0.2.0/24".parse().unwrap()
        );
    }

    #[test]
    fn section_defaults_apply_to_omitted_and_partial_sections() {
        let configured = config();
        assert!(configured.tun.enabled);
        assert_eq!(configured.tun.mtu, 1280);
        assert!(configured.tun.clamp_mss);
        assert_eq!(configured.runtime.pcap_buffer_packets, 0);
        assert_eq!(configured.runtime.shutdown_timeout_secs, 10);
        assert_eq!(configured.link_health, LinkHealthConfig::default());
        assert_eq!(configured.path_migration, PathMigrationConfig::default());
        assert_eq!(configured.repair_rate, 0.0);

        let partial = config_where(
            "connect_to: [b]\n",
            "connect_to: [{peer: b}]\nruntime: {pcap_buffer_packets: 8}\nlink_health: {keepalive_secs: 5}\npath_migration: {deadline_secs: 7}\nnft_healthy_set: {}\n",
        );
        #[cfg(not(target_os = "linux"))]
        assert!(partial.is_err());
        #[cfg(target_os = "linux")]
        {
            let partial = partial.unwrap();
            assert_eq!(partial.connect_to[0].repair_rate(), 0.0);
            assert_eq!(partial.runtime.pcap_buffer_packets, 8);
            assert_eq!(partial.runtime.shutdown_timeout_secs, 10);
            assert_eq!(partial.link_health.keepalive_secs, 5);
            assert_eq!(partial.link_health.idle_timeout_secs, 35);
            assert_eq!(partial.link_health.reconnect_interval_secs, 2);
            assert_eq!(partial.path_migration.readiness_stability_secs, 1);
            assert_eq!(partial.path_migration.deadline_secs, 7);
            assert_eq!(partial.path_migration.drain_timeout_secs, 1);
        }
    }

    /// Every configuration shipped under `examples/` loads, except where it
    /// uses a section the host platform does not support.
    #[test]
    fn shipped_example_configs_load() {
        fn yaml_files(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    yaml_files(&path, files);
                } else if path
                    .extension()
                    .is_some_and(|extension| extension == "yaml")
                {
                    files.push(path);
                }
            }
        }
        let mut files = Vec::new();
        yaml_files(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("examples"),
            &mut files,
        );
        assert!(files.len() >= 4, "{files:?}");
        for path in files {
            let result = Config::load(&path);
            if !cfg!(target_os = "linux") && path.ends_with("examples/client.yaml") {
                let error = result.unwrap_err().to_string();
                assert!(
                    error.contains("direct is supported only on Linux"),
                    "{error}"
                );
            } else {
                result.unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            }
        }
    }
}
