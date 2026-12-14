//! Cross-field invariants of a converted [`Config`]. Each section validator
//! reports the first violation it finds; [`Config::validate`] runs them in a
//! fixed order.

use super::{
    CarrierProtocol, Config, ConfigError, ConfiguredPath, DirectConfig, FakeIpConfig,
    FakeTcpResetKey, IDENTITY_KEY_ENV, LifecycleCommands, LinkHealthConfig, PathMigrationConfig,
    Peer, RouteOverride, RouteSourceSelector, RuntimeConfig, SelectorSource,
};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, HashSet},
    env,
};

/// Fails with `message` unless `holds`.
fn require(holds: bool, message: impl Into<String>) -> Result<(), ConfigError> {
    if holds {
        Ok(())
    } else {
        Err(ConfigError::Invalid(message.into()))
    }
}

impl Config {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        require(!self.id.is_empty(), "id is required")?;
        require(
            !self.id.contains(['/', '\0']),
            "id must not contain path separators or NUL",
        )?;
        self.fake_tcp_reset_key.validate()?;
        self.validate_fake_ip()?;
        self.validate_netfilter()?;
        self.validate_carriers()?;
        self.runtime.validate()?;
        self.validate_identity_sources()?;
        self.validate_tun()?;
        self.link_health.validate()?;
        self.path_migration.validate()?;
        self.validate_peers()?;
        self.validate_policies()?;
        self.validate_dialing()?;
        self.validate_paths()
    }

    /// The FakeIP section, and the features that work only through it.
    fn validate_fake_ip(&self) -> Result<(), ConfigError> {
        if let Some(fake) = &self.fake_ip {
            return fake.validate(&self.tun.addresses);
        }
        let has_domain_routes = self.route_selectors().any(|selector| {
            matches!(selector.source, SelectorSource::Domain(_))
                || self.domain_set(selector).is_some()
        });
        require(
            !has_domain_routes,
            "domain routes and site sets containing domains require fake_ip to be configured",
        )?;
        let has_upstream_overrides = self.peers.values().any(|peer| {
            peer.upstream_dns.is_some()
                || peer
                    .paths
                    .iter()
                    .any(|path| path.override_upstream_dns.is_some())
        });
        require(
            !has_upstream_overrides,
            "peer/path upstream_dns overrides require fake_ip to be configured",
        )
    }

    /// Packet marks, healthy-route nft sets and local direct reinjection.
    fn validate_netfilter(&self) -> Result<(), ConfigError> {
        require(
            cfg!(target_os = "linux") || self.nft_healthy_set.is_none(),
            "nft healthy route sets are supported only on Linux",
        )?;
        require(
            self.fwmark != Some(0),
            "fwmark must be non-zero when configured",
        )?;
        match &self.direct {
            Some(direct) => direct.validate(self.fwmark),
            None => Ok(()),
        }
    }

    fn validate_carriers(&self) -> Result<(), ConfigError> {
        self.listen_endpoint()?;
        // A carrier interface is macOS-only and fake-TCP is Linux-only, so
        // the two are never combined.
        require(
            cfg!(target_os = "linux")
                || !self.carrier_protocols().any(CarrierProtocol::is_fake_tcp),
            "quicp is supported only on Linux",
        )?;
        if let Some(interface) = &self.carrier_interface {
            require(
                !interface.contains('\0'),
                "carrier_interface must not contain NUL bytes",
            )?;
            require(
                cfg!(target_os = "macos"),
                "carrier_interface is supported only on macOS",
            )?;
        }
        Ok(())
    }

    fn validate_identity_sources(&self) -> Result<(), ConfigError> {
        require(
            self.identity_key.is_none() || self.identity_key_path.is_none(),
            "configure at most one of identity_key or identity_key_path",
        )?;
        require(
            self.identity_key.is_some()
                || self.identity_key_path.is_some()
                || env::var_os(IDENTITY_KEY_ENV).is_some(),
            format!("configure identity_key, identity_key_path, or {IDENTITY_KEY_ENV}"),
        )
    }

    /// The TUN device and the features that need it, including its hooks.
    fn validate_tun(&self) -> Result<(), ConfigError> {
        for (field, commands) in [("post_up", &self.post_up), ("pre_down", &self.pre_down)] {
            if let Some(commands) = commands {
                commands.validate(field)?;
            }
        }
        if self.tun.enabled {
            require(
                !self.tun.addresses.is_empty(),
                "at least one TUN address is required when tun.enabled is true",
            )?;
            return require(
                (576..=9000).contains(&self.tun.mtu),
                "TUN MTU must be 576..=9000",
            );
        }
        require(
            self.post_up.is_none() && self.pre_down.is_none(),
            "post_up and pre_down require tun.enabled to be true",
        )?;
        require(
            self.allowed_routes.is_empty()
                && self.allowed_local_ports.is_empty()
                && self.route_imports().is_empty()
                && self.domain_route_imports().is_empty()
                && self.override_route_prefixes().is_empty(),
            "allowed_routes, allowed_local_ports, peer routes, and path overrides require tun.enabled to be true",
        )?;
        require(
            self.direct.is_none(),
            "direct requires tun.enabled to be true",
        )
    }

    fn validate_peers(&self) -> Result<(), ConfigError> {
        let max_peers = crate::topology::MAX_NEIGHBORS_PER_LSA;
        require(
            self.peers.len() <= max_peers,
            format!("at most {max_peers} peers are supported by one local topology advertisement"),
        )?;
        let mut keys = HashSet::new();
        for (name, peer) in &self.peers {
            require(
                keys.insert(peer.public_key.to_bytes()),
                format!("peers.{name}.public_key duplicates another configured peer identity"),
            )?;
        }
        Ok(())
    }

    fn validate_policies(&self) -> Result<(), ConfigError> {
        for route in &self.allowed_routes {
            require(
                !route.allow.is_empty(),
                "allowed_route.allow must not be empty",
            )?;
            route.r#for.validate("allowed_route")?;
        }
        for rule in &self.allowed_local_ports {
            require(
                !rule.allow.is_empty(),
                "allowed_port.allow must not be empty",
            )?;
            rule.r#for.validate("allowed_port")?;
        }
        Ok(())
    }

    fn validate_dialing(&self) -> Result<(), ConfigError> {
        validate_repair_rate(self.repair_rate, "repair_rate")?;
        let mut targets = HashSet::new();
        for target in &self.connect_to {
            let name = target.peer_name();
            validate_repair_rate(
                target.repair_rate(),
                &format!("connect_to.{name}.repair_rate"),
            )?;
            require(
                targets.insert(name),
                format!("connect_to repeats peer {name}"),
            )?;
            let peer = self.peers.get(name).ok_or_else(|| {
                ConfigError::Invalid(format!("connect_to peer {name} is not configured"))
            })?;
            require(
                !peer.endpoints.is_empty(),
                format!("connect_to peer {name} has no endpoint"),
            )?;
        }
        Ok(())
    }

    /// Manual paths with their overrides and DNS upstreams, and the
    /// constraints of automatic paths.
    fn validate_paths(&self) -> Result<(), ConfigError> {
        for (destination, peer) in &self.peers {
            require(
                !peer.upstream_dns.as_ref().is_some_and(Vec::is_empty),
                format!("peers.{destination}.upstream_dns must not be empty when configured"),
            )?;
            for configured in &peer.paths {
                configured.validate(&self.id, destination, &self.peers)?;
            }
        }
        for (destination, constraint) in &self.path_policies {
            require(
                self.peers.contains_key(destination),
                format!("path policy destination {destination} is not a configured peer"),
            )?;
            constraint.validate().map_err(|error| {
                ConfigError::Invalid(format!("path policy for {destination}: {error}"))
            })?;
        }
        Ok(())
    }
}

impl FakeTcpResetKey {
    fn validate(&self) -> Result<(), ConfigError> {
        let valid = match self {
            Self::Disabled(enabled) => !enabled,
            Self::Key(key) => !key.expose().is_empty(),
        };
        require(
            valid,
            "fake_tcp_reset_key must be false or a non-empty string",
        )
    }
}

impl FakeIpConfig {
    fn validate(&self, tun_addresses: &[IpNet]) -> Result<(), ConfigError> {
        require(
            self.listen.port() != 0,
            "fake_ip.listen port must not be zero",
        )?;
        require(
            !self.upstream_dns.is_empty(),
            "fake_ip.upstream_dns must not be empty",
        )?;
        require(
            self.min_cache_ttl_secs != 0
                && self.min_cache_ttl_secs <= self.max_cache_ttl_secs
                && self.max_entries != 0,
            "fake_ip requires 0 < min_cache_ttl_secs <= max_cache_ttl_secs and max_entries > 0",
        )?;
        require(
            self.ipv4_pool.addr().is_ipv4() && self.ipv6_pool.addr().is_ipv6(),
            "fake_ip IPv4/IPv6 pools must use their declared address family",
        )?;
        let pools = [self.ipv4_pool, self.ipv6_pool];
        for (index, pool) in pools.iter().enumerate() {
            let overlaps = tun_addresses
                .iter()
                .chain(&pools[index + 1..])
                .any(|other| prefixes_overlap(*pool, *other));
            require(
                !overlaps,
                format!("fake_ip pool {pool} overlaps another FakeIP or TUN prefix"),
            )?;
        }
        Ok(())
    }
}

impl DirectConfig {
    fn validate(&self, carrier_fwmark: Option<u32>) -> Result<(), ConfigError> {
        require(self.dscp <= 63, "direct.dscp must be within 0..=63")?;
        require(
            self.conntrack_zone != 0,
            "direct.conntrack_zone must be non-zero",
        )?;
        require(
            self.fwmark != Some(0),
            "direct.fwmark must be non-zero when configured",
        )?;
        require(
            self.fwmark.is_none() || self.fwmark != carrier_fwmark,
            "fwmark and direct.fwmark must differ: the carrier SO_MARK and the reinjected-packet mark are distinct mark spaces",
        )?;
        require(
            cfg!(target_os = "linux"),
            "direct is supported only on Linux",
        )?;
        for (index, route) in self.routes.iter().enumerate() {
            require(
                !route.bind,
                format!("direct.routes[{index}].bind is not supported"),
            )?;
        }
        Ok(())
    }
}

impl LifecycleCommands {
    fn validate(&self, field: &str) -> Result<(), ConfigError> {
        require(
            !self.0.is_empty()
                && !self
                    .0
                    .iter()
                    .any(|command| command.trim().is_empty() || command.contains('\0')),
            format!("{field} must be a non-empty command list without blank commands or NUL bytes"),
        )
    }
}

impl RuntimeConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        require(
            self.metrics_listen
                .is_none_or(|address| address.ip().is_loopback()),
            "runtime.metrics_listen must bind a loopback address",
        )?;
        require(
            (1..=60).contains(&self.shutdown_timeout_secs),
            "runtime.shutdown_timeout_secs must be 1..=60",
        )?;
        require(
            self.pcap_buffer_packets <= 65_536,
            "runtime.pcap_buffer_packets must be 0..=65536",
        )
    }
}

impl LinkHealthConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        require(
            self.keepalive_secs != 0 && self.idle_timeout_secs > self.keepalive_secs,
            "link_health.idle_timeout_secs must be greater than non-zero keepalive_secs",
        )?;
        let topology_ttl = crate::timing::active().topology_advertisement_ttl_secs;
        require(
            self.keepalive_secs < topology_ttl,
            format!(
                "link_health.keepalive_secs must be less than topology LSA TTL ({topology_ttl} seconds)"
            ),
        )?;
        require(
            self.reconnect_interval_secs != 0,
            "link_health.reconnect_interval_secs must be non-zero",
        )
    }
}

impl PathMigrationConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        require(
            self.readiness_stability_secs != 0
                && self.deadline_secs != 0
                && self.readiness_stability_secs <= self.deadline_secs
                && self.drain_timeout_secs <= self.deadline_secs,
            "path_migration requires non-zero stability/deadline values with stability and drain <= deadline",
        )
    }
}

impl ConfiguredPath {
    fn validate(
        &self,
        local: &str,
        destination: &str,
        peers: &BTreeMap<String, Peer>,
    ) -> Result<(), ConfigError> {
        let path = &self.path;
        let max_hops = crate::circuit::MAX_OPEN_PATH_HOPS;
        require(
            path.len() <= max_hops,
            format!("path to {destination} exceeds {max_hops} nodes"),
        )?;
        require(
            path.len() >= 2
                && path.first().is_some_and(|node| node == local)
                && path.last().is_some_and(|node| node == destination),
            format!("path to {destination} must start at {local} and end at {destination}"),
        )?;
        let mut seen = HashSet::new();
        for node in path {
            require(
                seen.insert(node),
                format!("path to {destination} has a loop at {node}"),
            )?;
            require(
                node == local || node == destination || peers.contains_key(node),
                format!("path relay {node} is not a configured peer"),
            )?;
        }
        let has_wildcard = self
            .override_routes
            .iter()
            .any(|route| route.selector().is_none());
        require(
            !has_wildcard || self.override_routes.len() == 1,
            format!("path to {destination} cannot combine wildcard and prefix override routes"),
        )?;
        let mut selectors = HashSet::new();
        for selector in self
            .override_routes
            .iter()
            .filter_map(RouteOverride::selector)
        {
            require(
                selectors.insert(&selector.source),
                format!(
                    "path to {destination} repeats override selector {}",
                    selector.source
                ),
            )?;
        }
        require(
            !self
                .override_upstream_dns
                .as_ref()
                .is_some_and(Vec::is_empty),
            format!(
                "path to {destination} override_upstream_dns must not be empty when configured"
            ),
        )
    }
}

impl RouteSourceSelector {
    fn validate(&self, field: &str) -> Result<(), ConfigError> {
        match self {
            Self::Nodes(nodes) => {
                require(!nodes.is_empty(), format!("{field}.for must not be empty"))?;
                let negated = nodes.iter().filter(|node| node.starts_with('!')).count();
                require(
                    negated == 0 || negated == nodes.len(),
                    format!("{field}.for cannot mix allowed and denied node selectors"),
                )?;
                require(
                    !nodes.iter().any(|node| node == "!"),
                    format!("{field}.for contains an invalid negated node"),
                )
            }
            Self::Keyword(value) => require(
                value == "any_known" || value == "any_inc_unknown",
                format!("{field}.for must be any_known or any_inc_unknown"),
            ),
        }
    }
}

fn validate_repair_rate(rate: f64, field: &str) -> Result<(), ConfigError> {
    require(
        (0.0..=crate::fec::MAX_RATE).contains(&rate),
        format!(
            "{field} must be a finite value between 0 and {}",
            crate::fec::MAX_RATE
        ),
    )?;
    require(
        rate == 0.0 || rate >= 0.001,
        format!("{field} must be 0 or at least 0.001"),
    )
}

fn prefixes_overlap(left: IpNet, right: IpNet) -> bool {
    left.addr().is_ipv4() == right.addr().is_ipv4()
        && (left.contains(&right.network()) || right.contains(&left.network()))
}
