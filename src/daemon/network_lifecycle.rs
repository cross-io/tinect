//! Daemon-owned host-network resource lifecycle.
//!
//! Keeping ownership and rollback here makes the composition root responsible
//! for wiring components, not for reproducing platform cleanup sequencing.

use std::{collections::HashSet, sync::Arc};
use tinect::{config::Config, platform, runtime::DaemonSupervisor};

/// Owns host-network resources created during daemon startup.
///
/// The ownership ledger records only resources that were actually installed.
/// Cleanup therefore does not have to reconstruct state from configuration,
/// which is especially important when startup fails part way through or when
/// the effective TUN name was allocated by the platform.
pub(crate) struct NetworkResources {
    pub(crate) tun_device: Option<platform::TunDevice>,
    pub(crate) exit_network: Option<platform::ExitNetworkState>,
    pub(crate) tun_input_firewall: Option<platform::TunInputFirewallState>,
    pub(crate) direct_firewall: Option<platform::DirectFirewallState>,
    pub(crate) direct_nat: Option<platform::DirectNatState>,
    pub(crate) tun_name: Option<String>,
    pub(crate) lifecycle_hooks_active: bool,
    pub(crate) underlay_routes: Option<platform::UnderlayRouteOwnership>,
    managed_overlay_routes: Arc<tokio::sync::RwLock<HashSet<ipnet::IpNet>>>,
    overlay_routes: Arc<tokio::sync::RwLock<platform::OverlayRouteOwnership>>,
}

impl Default for NetworkResources {
    fn default() -> Self {
        Self {
            tun_device: None,
            exit_network: None,
            tun_input_firewall: None,
            direct_firewall: None,
            direct_nat: None,
            tun_name: None,
            lifecycle_hooks_active: false,
            underlay_routes: None,
            managed_overlay_routes: Arc::new(tokio::sync::RwLock::new(HashSet::new())),
            overlay_routes: Arc::new(tokio::sync::RwLock::new(Default::default())),
        }
    }
}

impl NetworkResources {
    pub(crate) fn managed_overlay_routes(&self) -> Arc<tokio::sync::RwLock<HashSet<ipnet::IpNet>>> {
        self.managed_overlay_routes.clone()
    }

    pub(crate) fn overlay_routes(
        &self,
    ) -> Arc<tokio::sync::RwLock<platform::OverlayRouteOwnership>> {
        self.overlay_routes.clone()
    }

    pub(crate) async fn cleanup(&mut self) -> Result<(), String> {
        let mut failures = Vec::new();
        if let Some(state) = self.exit_network.as_ref() {
            match platform::cleanup_exit_network(state) {
                Ok(()) => self.exit_network = None,
                Err(error) => failures.push(format!("exit network: {error}")),
            }
        }
        if let Some(state) = self.tun_input_firewall.as_ref() {
            match platform::cleanup_tun_input_firewall(state) {
                Ok(()) => self.tun_input_firewall = None,
                Err(error) => failures.push(format!("TUN input firewall: {error}")),
            }
        }
        if let Some(state) = self.direct_firewall.as_ref() {
            match platform::cleanup_direct_firewall(state) {
                Ok(()) => self.direct_firewall = None,
                Err(error) => failures.push(format!("direct firewall: {error}")),
            }
        }
        if let Some(state) = self.direct_nat.as_ref() {
            match platform::cleanup_direct_nat(state) {
                Ok(()) => self.direct_nat = None,
                Err(error) => failures.push(format!("direct NAT: {error}")),
            }
        }
        if let Some(tun_name) = self.tun_name.clone() {
            let ownership = {
                let mut current = self.overlay_routes.write().await;
                std::mem::take(&mut *current)
            };
            match platform::cleanup_overlay_routes(&tun_name, &ownership).await {
                Ok(()) => {
                    self.managed_overlay_routes.write().await.clear();
                }
                Err(error) => {
                    failures.push(format!("overlay routes: {error}"));
                    *self.overlay_routes.write().await = ownership;
                }
            }
        }
        if let Some(underlay_routes) = self.underlay_routes.take() {
            match platform::cleanup_underlay_routes(&underlay_routes).await {
                Ok(()) => {}
                Err(error) => {
                    failures.push(format!("underlay routes: {error}"));
                    self.underlay_routes = Some(underlay_routes);
                }
            }
        }
        if failures.is_empty() {
            self.tun_device = None;
            Ok(())
        } else {
            Err(failures.join("; "))
        }
    }

    pub(crate) async fn rollback(&mut self, supervisor: &DaemonSupervisor, config: &Config) {
        let mut failures = Vec::new();
        if let Err(error) = supervisor
            .shutdown(std::time::Duration::from_secs(
                config.runtime.shutdown_timeout_secs,
            ))
            .await
        {
            failures.push(error);
        }
        if let Err(error) = self.cleanup().await {
            failures.push(error);
        }
        if !failures.is_empty() {
            tracing::error!(error = %failures.join("; "), "startup rollback left resources behind");
        }
    }
}

pub(crate) fn managed_overlay_prefixes(config: &Config) -> Vec<ipnet::IpNet> {
    let mut prefixes = config
        .managed_route_imports()
        .into_iter()
        .map(|route| route.prefix)
        .collect::<Vec<_>>();
    prefixes.sort_unstable();
    prefixes.dedup();
    prefixes
}

pub(crate) async fn sync_managed_overlay_routes(
    tun_name: &str,
    active: &mut HashSet<ipnet::IpNet>,
    ownership: &mut platform::OverlayRouteOwnership,
    desired: HashSet<ipnet::IpNet>,
) -> Result<(), platform::PlatformError> {
    if ownership.has_uncommitted(active) {
        let pending = ownership.take_uncommitted(active);
        if let Err(error) = platform::cleanup_overlay_routes(tun_name, &pending).await {
            ownership.extend(pending);
            return Err(error);
        }
    }
    let to_add = desired.difference(active).copied().collect::<Vec<_>>();
    if !to_add.is_empty() {
        let mut installed = platform::RouteInstallOwnership::default();
        let result = platform::install_overlay_routes(tun_name, &to_add, &[], &mut installed).await;
        ownership.extend(installed.overlay);
        result?;
    }
    let to_remove_set = active.difference(&desired).copied().collect::<HashSet<_>>();
    if !to_remove_set.is_empty() {
        let withdrawing = ownership.take(&to_remove_set);
        if let Err(error) = platform::cleanup_overlay_routes(tun_name, &withdrawing).await {
            ownership.extend(withdrawing);
            // Preserve the previous logical snapshot when removal fails. Undo
            // this attempt's additions and retain any failed ownership tokens.
            let to_add_set = to_add.iter().copied().collect::<HashSet<_>>();
            let added = ownership.take(&to_add_set);
            let rollback = platform::cleanup_overlay_routes(tun_name, &added).await;
            ownership.extend(added);
            if let Err(rollback) = rollback {
                return Err(platform::PlatformError::Command(format!(
                    "{error}; addition rollback failed: {rollback}"
                )));
            }
            return Err(error);
        }
    }
    *active = desired;
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_overlay_prefixes_are_sorted_and_deduplicated() {
        let mut config = crate::daemon::test_support::minimal_config();
        config.fake_ip = Some(tinect::config::FakeIpConfig {
            listen: "127.0.0.1:5354".parse().unwrap(),
            upstream_dns: vec![serde_yaml::from_str("1.1.1.1").unwrap()],
            disable_ipv6: false,
            ipv4_pool: "198.18.0.0/15".parse().unwrap(),
            ipv6_pool: "fd74:696e:6563:7400::/64".parse().unwrap(),
            min_cache_ttl_secs: 60,
            max_cache_ttl_secs: 86_400,
            max_entries: 1024,
        });
        assert_eq!(
            managed_overlay_prefixes(&config),
            vec![
                "198.18.0.0/15".parse().unwrap(),
                "fd74:696e:6563:7400::/64".parse().unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn cleanup_and_rollback_without_owned_resources_are_safe() {
        let config = crate::daemon::test_support::minimal_config();
        let mut resources = NetworkResources::default();
        resources.cleanup().await.unwrap();

        let supervisor = DaemonSupervisor::default();
        resources.rollback(&supervisor, &config).await;
        assert!(supervisor.is_shutting_down());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn network_resources_keep_tun_alive_until_cleanup() {
        if unsafe { libc::geteuid() } != 0
            || std::env::var_os("TINECT_RUN_NETFILTER_TESTS").is_none()
        {
            return;
        }
        let _network_namespace = crate::test_support::NetworkNamespace::enter();
        let device = platform::create_tun(&tinect::config::TunConfig {
            enabled: true,
            name: "tnctown0".into(),
            addresses: vec!["10.69.0.1/32".parse().unwrap()],
            mtu: 1280,
            clamp_mss: true,
        })
        .unwrap();
        let name = device.name().unwrap();
        let mut resources = NetworkResources {
            tun_device: Some(device.clone()),
            tun_name: Some(name.clone()),
            ..Default::default()
        };
        drop(device);
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let connection_task = tokio::spawn(connection);
        let exists = || async {
            let mut links = handle.link().get().execute();
            while let Some(link) = futures_util::TryStreamExt::try_next(&mut links)
                .await
                .unwrap()
            {
                if link.attributes.iter().any(|attribute| {
                    matches!(
                        attribute,
                        rtnetlink::packet_route::link::LinkAttribute::IfName(if_name)
                            if if_name == &name
                    )
                }) {
                    return true;
                }
            }
            false
        };
        assert!(exists().await);
        resources.cleanup().await.unwrap();
        assert!(!exists().await);
        connection_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_overlay_route_sync_commits_additions_and_removals() {
        if unsafe { libc::geteuid() } != 0
            || std::env::var_os("TINECT_RUN_NETFILTER_TESTS").is_none()
        {
            return;
        }
        let _network_namespace = crate::test_support::NetworkNamespace::enter();
        let device = platform::create_tun(&tinect::config::TunConfig {
            enabled: true,
            name: "tinectcvnet".into(),
            addresses: vec!["10.64.0.1/32".parse().unwrap()],
            mtu: 1280,
            clamp_mss: true,
        })
        .unwrap();
        let name = device.name().unwrap();
        let prefix = "192.0.2.0/24".parse().unwrap();
        let desired = HashSet::from([prefix]);
        let mut active = HashSet::new();
        let mut ownership = platform::OverlayRouteOwnership::default();

        sync_managed_overlay_routes(&name, &mut active, &mut ownership, desired.clone())
            .await
            .unwrap();
        assert_eq!(active, desired);

        sync_managed_overlay_routes(&name, &mut active, &mut ownership, HashSet::new())
            .await
            .unwrap();
        assert!(active.is_empty());
    }
}
