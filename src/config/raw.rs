//! The YAML schema of the sections that need parsing, and the single
//! conversion of a whole document into a [`Config`].
//!
//! Conversion parses carrier URLs, public keys and nft targets and resolves
//! route selectors against one route-set registry, so the types downstream
//! hold only parsed values. Cross-field invariants are checked afterwards by
//! [`Config::validate`].

use super::{
    AllowedLocalPort, AllowedRoute, CarrierEndpoint, Config, ConfigError, ConfiguredPath,
    ConnectTarget, DirectConfig, DnsServer, FakeIpConfig, FakeTcpResetKey, LifecycleCommands,
    LinkHealthConfig, NftHealthySetConfig, OverridePriority, PathMigrationConfig, Peer, PeerRoute,
    RouteOverride, RouteSelector, RuntimeConfig, SelectorSource, TunConfig,
};
use crate::{identity, route_sets::RouteSetLoader, secret::Secret, topology::PathConstraint};
use ed25519_dalek::VerifyingKey;
use ipnet::IpNet;
use serde::Deserialize;
use std::{collections::BTreeMap, path::Path, sync::Arc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawConfig {
    id: String,
    #[serde(default = "default_accept_connections")]
    accept_connections: bool,
    #[serde(default)]
    allow_transit: bool,
    #[serde(default)]
    identity_key: Option<Secret>,
    #[serde(default)]
    identity_key_path: Option<String>,
    #[serde(default)]
    listen: String,
    #[serde(default)]
    fake_tcp_reset_key: FakeTcpResetKey,
    #[serde(default)]
    fwmark: Option<u32>,
    #[serde(default = "default_managed_routes")]
    managed_routes: bool,
    #[serde(default)]
    carrier_interface: Option<String>,
    #[serde(default)]
    dns_servers: Vec<DnsServer>,
    #[serde(default)]
    fake_ip: Option<FakeIpConfig>,
    #[serde(default)]
    nft_healthy_set: Option<NftHealthySetConfig>,
    #[serde(default)]
    direct: Option<RawDirect>,
    #[serde(default)]
    post_up: Option<LifecycleCommands>,
    #[serde(default)]
    pre_down: Option<LifecycleCommands>,
    tun: TunConfig,
    #[serde(default)]
    runtime: RuntimeConfig,
    #[serde(default)]
    link_health: LinkHealthConfig,
    #[serde(default)]
    path_migration: PathMigrationConfig,
    #[serde(default)]
    peers: BTreeMap<String, RawPeer>,
    #[serde(default)]
    connect_to: Vec<ConnectTarget>,
    #[serde(default)]
    repair_rate: f64,
    #[serde(default)]
    path_policies: BTreeMap<String, PathConstraint>,
    #[serde(default)]
    allowed_routes: Vec<AllowedRoute>,
    #[serde(default)]
    allowed_local_ports: Vec<AllowedLocalPort>,
}

fn default_accept_connections() -> bool {
    true
}

fn default_managed_routes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPeer {
    public_key: String,
    endpoints: Vec<String>,
    #[serde(default)]
    upstream_dns: Option<Vec<DnsServer>>,
    #[serde(default)]
    accept_connections: Option<bool>,
    #[serde(default)]
    allow_transit: Option<bool>,
    #[serde(default)]
    allow_relay: Option<bool>,
    #[serde(default)]
    bind_addresses: Vec<IpNet>,
    #[serde(default)]
    routes: Vec<RawRoute>,
    #[serde(default)]
    paths: Vec<RawPath>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPath {
    path: Vec<String>,
    #[serde(default)]
    override_routes: Vec<RawRouteOverride>,
    #[serde(default)]
    override_upstream_dns: Option<Vec<DnsServer>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDirect {
    #[serde(default)]
    fallback: bool,
    dscp: u8,
    #[serde(default)]
    fwmark: Option<u32>,
    conntrack_zone: u16,
    #[serde(default)]
    routes: Vec<RawRoute>,
}

/// A peer or direct route. Its shape is checked during deserialization, so
/// the errors carry the YAML location.
#[derive(Debug, Deserialize)]
#[serde(try_from = "RouteFields")]
struct RawRoute {
    source: SelectorSource,
    priority: u32,
    bind: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFields {
    #[serde(default)]
    ip_cidr: Option<IpNet>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    site_set: Option<String>,
    #[serde(default = "default_route_priority")]
    priority: u32,
    #[serde(default)]
    bind: bool,
}

fn default_route_priority() -> u32 {
    100
}

impl TryFrom<RouteFields> for RawRoute {
    type Error = &'static str;

    fn try_from(fields: RouteFields) -> Result<Self, Self::Error> {
        let mut sources = selector_sources(fields.ip_cidr, fields.domain, fields.site_set);
        let (Some(source), None) = (sources.next(), sources.next()) else {
            return Err("route must specify exactly one of ip_cidr, domain, or site_set");
        };
        if fields.bind && !matches!(source, SelectorSource::IpCidr(_)) {
            return Err("route bind requires an ip_cidr selector");
        }
        Ok(Self {
            source,
            priority: fields.priority,
            bind: fields.bind,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouteOverride {
    #[serde(default)]
    ip_cidr: Option<IpNet>,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    site_set: Option<String>,
    #[serde(default)]
    priority: Option<u32>,
    #[serde(default)]
    priority_delta: Option<i64>,
}

fn selector_sources(
    ip_cidr: Option<IpNet>,
    domain: Option<String>,
    site_set: Option<String>,
) -> impl Iterator<Item = SelectorSource> {
    [
        ip_cidr.map(SelectorSource::IpCidr),
        domain.map(SelectorSource::Domain),
        site_set.map(SelectorSource::SiteSet),
    ]
    .into_iter()
    .flatten()
}

impl RawConfig {
    /// Parses every section once. Route sets are loaded in declaration order
    /// (peers by name, then `direct`), which fixes their [`SetId`]s.
    ///
    /// [`SetId`]: crate::route_sets::SetId
    pub(super) fn into_config(self, base: &Path) -> Result<Config, ConfigError> {
        let listen = (!self.listen.is_empty())
            .then(|| self.listen.parse())
            .transpose()?;
        let nft_healthy_set = self
            .nft_healthy_set
            .as_ref()
            .map(NftHealthySetConfig::targets)
            .transpose()?;
        let mut loader = RouteSetLoader::new(base);
        let peers = self
            .peers
            .into_iter()
            .map(|(name, peer)| Ok((name.clone(), peer.into_peer(&name, &mut loader)?)))
            .collect::<Result<_, ConfigError>>()?;
        let direct = self
            .direct
            .map(|direct| direct.into_direct(&mut loader))
            .transpose()?;
        Ok(Config {
            id: self.id,
            accept_connections: self.accept_connections,
            allow_transit: self.allow_transit,
            identity_key: self.identity_key,
            identity_key_path: self.identity_key_path,
            listen,
            fake_tcp_reset_key: self.fake_tcp_reset_key,
            fwmark: self.fwmark,
            managed_routes: self.managed_routes,
            carrier_interface: self.carrier_interface,
            dns_servers: self.dns_servers,
            fake_ip: self.fake_ip,
            route_sets: Arc::new(loader.finish()),
            nft_healthy_set,
            direct,
            post_up: self.post_up,
            pre_down: self.pre_down,
            tun: self.tun,
            runtime: self.runtime,
            link_health: self.link_health,
            path_migration: self.path_migration,
            peers,
            connect_to: self.connect_to,
            repair_rate: self.repair_rate,
            path_policies: self.path_policies,
            allowed_routes: self.allowed_routes,
            allowed_local_ports: self.allowed_local_ports,
        })
    }
}

impl RawPeer {
    fn into_peer(self, name: &str, loader: &mut RouteSetLoader) -> Result<Peer, ConfigError> {
        let public_key = parse_public_key(&self.public_key, name)?;
        let endpoints = self
            .endpoints
            .iter()
            .enumerate()
            .map(|(index, endpoint)| {
                CarrierEndpoint::parse(endpoint, &format!("peers.{name}.endpoints[{index}]"))
            })
            .collect::<Result<_, _>>()?;
        let routes = self
            .routes
            .into_iter()
            .map(|route| route.resolve(loader))
            .collect::<Result<_, _>>()?;
        let paths = self
            .paths
            .into_iter()
            .map(|path| path.into_path(name, loader))
            .collect::<Result<_, _>>()?;
        Ok(Peer {
            public_key,
            endpoints,
            upstream_dns: self.upstream_dns,
            accept_connections: self.accept_connections,
            allow_transit: self.allow_transit,
            allow_relay: self.allow_relay,
            bind_addresses: self.bind_addresses,
            routes,
            paths,
        })
    }
}

fn parse_public_key(encoded: &str, peer: &str) -> Result<VerifyingKey, ConfigError> {
    let key = identity::decode_public(encoded)
        .map_err(|error| ConfigError::Invalid(format!("peers.{peer}.public_key: {error}")))?;
    if identity::encode_public(&key) != encoded {
        return Err(ConfigError::Invalid(format!(
            "peers.{peer}.public_key must use canonical base64-no-pad encoding"
        )));
    }
    Ok(key)
}

impl RawPath {
    fn into_path(
        self,
        destination: &str,
        loader: &mut RouteSetLoader,
    ) -> Result<ConfiguredPath, ConfigError> {
        Ok(ConfiguredPath {
            path: self.path,
            override_routes: self
                .override_routes
                .into_iter()
                .map(|route| route.resolve(destination, loader))
                .collect::<Result<_, _>>()?,
            override_upstream_dns: self.override_upstream_dns,
        })
    }
}

impl RawDirect {
    fn into_direct(self, loader: &mut RouteSetLoader) -> Result<DirectConfig, ConfigError> {
        Ok(DirectConfig {
            fallback: self.fallback,
            dscp: self.dscp,
            fwmark: self.fwmark,
            conntrack_zone: self.conntrack_zone,
            routes: self
                .routes
                .into_iter()
                .map(|route| route.resolve(loader))
                .collect::<Result<_, _>>()?,
        })
    }
}

impl RawRoute {
    fn resolve(self, loader: &mut RouteSetLoader) -> Result<PeerRoute, ConfigError> {
        Ok(PeerRoute {
            selector: resolve_selector(self.source, loader)?,
            priority: self.priority,
            bind: self.bind,
        })
    }
}

impl RawRouteOverride {
    fn resolve(
        self,
        destination: &str,
        loader: &mut RouteSetLoader,
    ) -> Result<RouteOverride, ConfigError> {
        let invalid = |problem: &str| {
            ConfigError::Invalid(format!("path to {destination} override route {problem}"))
        };
        let priority = match (self.priority, self.priority_delta) {
            (Some(priority), None) => OverridePriority::Absolute(priority),
            (None, Some(delta)) => OverridePriority::Delta(delta),
            _ => {
                return Err(invalid(
                    "must specify exactly one of priority or priority_delta",
                ));
            }
        };
        let mut sources = selector_sources(self.ip_cidr, self.domain, self.site_set);
        let source = match (sources.next(), sources.next()) {
            (source, None) => source,
            _ => return Err(invalid("must use at most one selector")),
        };
        let Some(source) = source else {
            return Ok(RouteOverride::Wildcard(priority));
        };
        let OverridePriority::Absolute(priority) = priority else {
            return Err(invalid("with a selector must use priority"));
        };
        Ok(RouteOverride::Selector {
            selector: resolve_selector(source, loader)?,
            priority,
        })
    }
}

fn resolve_selector(
    source: SelectorSource,
    loader: &mut RouteSetLoader,
) -> Result<RouteSelector, ConfigError> {
    let set = match &source {
        SelectorSource::SiteSet(path) => loader.load(path),
        SelectorSource::Domain(domain) => loader.load_inline(domain),
        SelectorSource::IpCidr(prefix) => loader.load_inline(&format!("ip-cidr:{prefix}")),
    }
    .map_err(|error| ConfigError::Invalid(error.to_string()))?;
    Ok(RouteSelector { source, set })
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{RawConfig, RawRoute, SelectorSource};

    #[test]
    fn route_priority_defaults_to_100() {
        let route: RawRoute = serde_yaml::from_str("ip_cidr: 192.168.191.10/32\n").unwrap();
        assert_eq!(
            route.source,
            SelectorSource::IpCidr("192.168.191.10/32".parse().unwrap())
        );
        assert_eq!(route.priority, 100);
        assert!(!route.bind);
    }

    #[test]
    fn route_needs_exactly_one_selector_and_binds_only_an_ip_cidr() {
        for (yaml, message) in [
            (
                "ip_cidr: 192.0.2.0/24\ndomain: example.test\n",
                "route must specify exactly one of ip_cidr, domain, or site_set",
            ),
            (
                "priority: 1\n",
                "route must specify exactly one of ip_cidr, domain, or site_set",
            ),
            (
                "domain: example.test\nbind: true\n",
                "route bind requires an ip_cidr selector",
            ),
        ] {
            let error = serde_yaml::from_str::<RawRoute>(yaml).unwrap_err();
            assert!(error.to_string().contains(message), "{yaml}: {error}");
        }
        assert!(serde_yaml::from_str::<RawRoute>("192.168.191.10/32\n").is_err());
    }

    /// The annotated reference configuration in `docs/config.md` uses only
    /// fields of the schema.
    #[test]
    fn documented_configuration_matches_the_schema() {
        let docs = include_str!("../../docs/config.md");
        let yaml = docs
            .split("```yaml\n")
            .nth(1)
            .and_then(|block| block.split("```").next())
            .unwrap();
        serde_yaml::from_str::<RawConfig>(yaml).unwrap();
    }
}
