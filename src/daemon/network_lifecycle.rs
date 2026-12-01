//! Daemon-owned host-network resource lifecycle.
//!
//! Keeping ownership and rollback here makes the composition root responsible
//! for wiring components, not for reproducing platform cleanup sequencing.

use std::{collections::HashSet, sync::Arc};
use tinect::{config::Config, platform, runtime::DaemonSupervisor};

/// Detached platform work whose result must join the resource ledger even if
/// the logical route worker is cancelled before it can await the result.
struct PendingRouteOperation {
    operation: platform::RouteOperation,
    consumed: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
pub(crate) struct RouteOperationReceipt {
    pending: Arc<PendingRouteOperation>,
    ownership: Arc<tokio::sync::RwLock<platform::OverlayRouteOwnership>>,
}

impl RouteOperationReceipt {
    pub(crate) async fn wait(
        self,
    ) -> (
        platform::RouteInstallOwnership,
        Result<(), platform::PlatformError>,
    ) {
        let result = self.pending.operation.clone().wait().await;
        self.ownership
            .write()
            .await
            .extend(result.0.overlay.clone());
        self.pending
            .consumed
            .store(true, std::sync::atomic::Ordering::Release);
        result
    }
}

#[derive(Clone)]
pub(crate) struct RouteOperations {
    pending: Arc<std::sync::Mutex<Vec<Arc<PendingRouteOperation>>>>,
    ownership: Arc<tokio::sync::RwLock<platform::OverlayRouteOwnership>>,
}

impl Default for RouteOperations {
    fn default() -> Self {
        Self::new(Default::default())
    }
}

impl RouteOperations {
    fn new(ownership: Arc<tokio::sync::RwLock<platform::OverlayRouteOwnership>>) -> Self {
        Self {
            pending: Default::default(),
            ownership,
        }
    }
    pub(crate) fn install(
        &self,
        tun_name: &str,
        prefixes: &[ipnet::IpNet],
        underlay: &[std::net::IpAddr],
    ) -> RouteOperationReceipt {
        self.track(platform::spawn_route_install(tun_name, prefixes, underlay))
    }

    pub(crate) async fn cleanup(
        &self,
        tun_name: &str,
        ownership: platform::OverlayRouteOwnership,
    ) -> RouteOperationReceipt {
        let selected = ownership.prefixes().iter().copied().collect();
        self.ownership.write().await.take(&selected);
        self.track(platform::spawn_route_cleanup(tun_name, ownership))
    }

    fn track(&self, operation: platform::RouteOperation) -> RouteOperationReceipt {
        let receipt = RouteOperationReceipt {
            pending: Arc::new(PendingRouteOperation {
                operation,
                consumed: std::sync::atomic::AtomicBool::new(false),
            }),
            ownership: self.ownership.clone(),
        };
        let mut pending = self.pending.lock().expect("route operation lock");
        pending.retain(|operation| {
            !operation
                .consumed
                .load(std::sync::atomic::Ordering::Acquire)
        });
        pending.push(receipt.pending.clone());
        receipt
    }

    fn take_pending(&self) -> Vec<RouteOperationReceipt> {
        std::mem::take(&mut *self.pending.lock().expect("route operation lock"))
            .into_iter()
            .map(|pending| RouteOperationReceipt {
                pending,
                ownership: self.ownership.clone(),
            })
            .collect()
    }

    fn requeue(&self, receipt: RouteOperationReceipt) {
        self.pending
            .lock()
            .expect("route operation lock")
            .push(receipt.pending);
    }
}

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
    route_operations: RouteOperations,
    managed_overlay_routes: Arc<tokio::sync::RwLock<HashSet<ipnet::IpNet>>>,
    overlay_routes: Arc<tokio::sync::RwLock<platform::OverlayRouteOwnership>>,
    last_cleanup_error: Option<String>,
    #[cfg(test)]
    route_cleanup_hook: Option<Arc<dyn Fn() -> Option<platform::PlatformError> + Send + Sync>>,
}

impl Default for NetworkResources {
    fn default() -> Self {
        let overlay_routes = Arc::new(tokio::sync::RwLock::new(Default::default()));
        Self {
            tun_device: None,
            exit_network: None,
            tun_input_firewall: None,
            direct_firewall: None,
            direct_nat: None,
            tun_name: None,
            lifecycle_hooks_active: false,
            underlay_routes: None,
            route_operations: RouteOperations::new(overlay_routes.clone()),
            managed_overlay_routes: Arc::new(tokio::sync::RwLock::new(HashSet::new())),
            overlay_routes,
            last_cleanup_error: None,
            #[cfg(test)]
            route_cleanup_hook: None,
        }
    }
}

impl NetworkResources {
    pub(crate) fn route_operations(&self) -> RouteOperations {
        self.route_operations.clone()
    }

    pub(crate) fn managed_overlay_routes(&self) -> Arc<tokio::sync::RwLock<HashSet<ipnet::IpNet>>> {
        self.managed_overlay_routes.clone()
    }

    pub(crate) fn overlay_routes(
        &self,
    ) -> Arc<tokio::sync::RwLock<platform::OverlayRouteOwnership>> {
        self.overlay_routes.clone()
    }

    pub(crate) fn last_cleanup_error(&self) -> Option<&str> {
        self.last_cleanup_error.as_deref()
    }

    /// Keep the resource owner alive until recovery actually completes. A
    /// shutdown error is not permission to silently forget unreachable routes.
    pub(crate) async fn cleanup_until_complete(&mut self) {
        let mut attempts = 0_u64;
        loop {
            match self.cleanup().await {
                Ok(()) => return,
                Err(error) => {
                    attempts = attempts.saturating_add(1);
                    tracing::warn!(
                        attempts,
                        %error,
                        "resource cleanup failed; retaining ownership and retrying"
                    );
                    self.last_cleanup_error = Some(error);
                    let delay = std::time::Duration::from_millis(attempts.min(4) * 250);
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    pub(crate) async fn cleanup(&mut self) -> Result<(), String> {
        let mut failures = Vec::new();
        for operation in self.route_operations.take_pending() {
            let retry = operation.clone();
            match tokio::time::timeout(std::time::Duration::from_secs(5), operation.wait()).await {
                Ok((ownership, result)) => {
                    if let Err(error) = result {
                        tracing::warn!(%error, "route operation failed before final cleanup");
                    }
                    if !ownership.underlay.is_empty() {
                        self.underlay_routes
                            .get_or_insert_with(Default::default)
                            .extend(ownership.underlay);
                    }
                    // `Receipt::wait` already joined overlay ownership into
                    // the shared ledger, including cancelled workers' results.
                }
                Err(_) => {
                    failures.push("timed out collecting in-flight route operation".into());
                    self.route_operations.requeue(retry);
                }
            }
        }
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
            let mut ownership = {
                let mut current = self.overlay_routes.write().await;
                std::mem::take(&mut *current)
            };
            #[cfg(test)]
            let injected_error = self.route_cleanup_hook.as_ref().and_then(|hook| hook());
            #[cfg(not(test))]
            let injected_error = None;
            let cleanup_result = match injected_error {
                Some(error) => Err(error),
                None => platform::cleanup_owned_overlay_routes(&tun_name, &mut ownership).await,
            };
            match cleanup_result {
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
        self.cleanup_until_complete().await;
        if !failures.is_empty() {
            tracing::error!(error = %failures.join("; "), "startup rollback completed after supervision errors");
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
    operations: &RouteOperations,
    active: &mut HashSet<ipnet::IpNet>,
    ownership: &mut platform::OverlayRouteOwnership,
    desired: HashSet<ipnet::IpNet>,
) -> Result<(), platform::PlatformError> {
    if ownership.has_uncommitted(active) {
        let pending = ownership.take_uncommitted(active);
        let (pending, result) = operations.cleanup(tun_name, pending).await.wait().await;
        ownership.extend(pending.overlay);
        result?;
    }
    let to_add = desired.difference(active).copied().collect::<Vec<_>>();
    if !to_add.is_empty() {
        let (installed, result) = operations.install(tun_name, &to_add, &[]).wait().await;
        ownership.extend(installed.overlay);
        result?;
    }
    let to_remove_set = active.difference(&desired).copied().collect::<HashSet<_>>();
    if !to_remove_set.is_empty() {
        let withdrawing = ownership.take(&to_remove_set);
        let (withdrawing, result) = operations.cleanup(tun_name, withdrawing).await.wait().await;
        // A partially successful withdrawal is no longer logically active,
        // even when another selected prefix still needs cleanup.
        active.retain(|prefix| {
            !to_remove_set.contains(prefix) || withdrawing.overlay.needs_tun_delete(prefix)
        });
        ownership.extend(withdrawing.overlay);
        if let Err(error) = result {
            let to_add_set = to_add.iter().copied().collect::<HashSet<_>>();
            let added = ownership.take(&to_add_set);
            let (added, rollback) = operations.cleanup(tun_name, added).await.wait().await;
            if let Err(rollback) = rollback {
                ownership.extend(added.overlay);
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
    async fn has_route_via(handle: &rtnetlink::Handle, prefix: ipnet::IpNet, index: u32) -> bool {
        use futures_util::TryStreamExt;
        use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};
        let mut routes = handle
            .route()
            .get(rtnetlink::packet_route::route::RouteMessage::default())
            .execute();
        while let Some(route) = routes.try_next().await.unwrap() {
            let output = route.attributes.iter().any(
                |attribute| matches!(attribute, RouteAttribute::Oif(output) if *output == index),
            );
            let destination =
                route
                    .attributes
                    .iter()
                    .any(|attribute| match (attribute, prefix.addr()) {
                        (
                            RouteAttribute::Destination(RouteAddress::Inet(actual)),
                            std::net::IpAddr::V4(expected),
                        ) => *actual == expected,
                        (
                            RouteAttribute::Destination(RouteAddress::Inet6(actual)),
                            std::net::IpAddr::V6(expected),
                        ) => *actual == expected,
                        _ => false,
                    });
            if route.header.destination_prefix_length == prefix.prefix_len()
                && output
                && destination
            {
                return true;
            }
        }
        false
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
        use futures_util::TryStreamExt as _;
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let connection_task = tokio::spawn(connection);
        let index = handle
            .link()
            .get()
            .match_name(name.clone())
            .execute()
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .header
            .index;
        let prefix = "192.0.2.0/24".parse().unwrap();
        let desired = HashSet::from([prefix]);
        let mut active = HashSet::new();
        let mut ownership = platform::OverlayRouteOwnership::default();
        let operations = RouteOperations::default();

        sync_managed_overlay_routes(
            &name,
            &operations,
            &mut active,
            &mut ownership,
            desired.clone(),
        )
        .await
        .unwrap();
        assert_eq!(active, desired);
        assert!(has_route_via(&handle, prefix, index).await);
        assert!(ownership.owns_prefix(&prefix));

        sync_managed_overlay_routes(
            &name,
            &operations,
            &mut active,
            &mut ownership,
            HashSet::new(),
        )
        .await
        .unwrap();
        assert!(active.is_empty());
        assert!(!has_route_via(&handle, prefix, index).await);
        assert!(!ownership.owns_prefix(&prefix));
        connection_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cleanup_collects_route_operation_after_caller_cancellation() {
        use futures_util::TryStreamExt as _;
        if unsafe { libc::geteuid() } != 0
            || std::env::var_os("TINECT_RUN_NETFILTER_TESTS").is_none()
        {
            return;
        }
        let _network_namespace = crate::test_support::NetworkNamespace::enter();
        let device = platform::create_tun(&tinect::config::TunConfig {
            enabled: true,
            name: "tnctcnc0".into(),
            addresses: vec!["10.92.0.1/32".parse().unwrap()],
            mtu: 1280,
            clamp_mss: true,
        })
        .unwrap();
        let name = device.name().unwrap();
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let connection_task = tokio::spawn(connection);
        let administrator = handle
            .link()
            .get()
            .match_name("lo".into())
            .execute()
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .header
            .index;
        let prefix: ipnet::IpNet = "192.0.2.0/24".parse().unwrap();
        handle
            .route()
            .add(
                rtnetlink::RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                    .destination_prefix("192.0.2.0".parse().unwrap(), 24)
                    .output_interface(administrator)
                    .build(),
            )
            .execute()
            .await
            .unwrap();
        let mut resources = NetworkResources {
            tun_device: Some(device.clone()),
            tun_name: Some(name.clone()),
            ..Default::default()
        };
        let operation = resources.route_operations().install(&name, &[prefix], &[]);
        // Do not await the receipt: the worker can be cancelled here, while
        // the detached platform operation and resource-owned result finish.
        drop(operation);
        resources.cleanup().await.unwrap();
        assert!(has_route_via(&handle, prefix, administrator).await);
        connection_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn cleanup_retries_before_releasing_routes_and_tun() {
        use futures_util::TryStreamExt as _;
        if unsafe { libc::geteuid() } != 0
            || std::env::var_os("TINECT_RUN_NETFILTER_TESTS").is_none()
        {
            return;
        }
        let _network_namespace = crate::test_support::NetworkNamespace::enter();
        let device = platform::create_tun(&tinect::config::TunConfig {
            enabled: true,
            name: "tnctrecl0".into(),
            addresses: vec!["10.91.0.1/32".parse().unwrap()],
            mtu: 1280,
            clamp_mss: true,
        })
        .unwrap();
        let name = device.name().unwrap();
        let (connection, handle, _) = rtnetlink::new_connection().unwrap();
        let connection_task = tokio::spawn(connection);
        let administrator = handle
            .link()
            .get()
            .match_name("lo".into())
            .execute()
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .header
            .index;
        let prefix: ipnet::IpNet = "198.51.100.0/24".parse().unwrap();
        handle
            .route()
            .add(
                rtnetlink::RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                    .destination_prefix("198.51.100.0".parse().unwrap(), 24)
                    .output_interface(administrator)
                    .build(),
            )
            .execute()
            .await
            .unwrap();
        let mut resources = NetworkResources {
            tun_device: Some(device.clone()),
            tun_name: Some(name.clone()),
            ..Default::default()
        };
        let (_, result) = resources
            .route_operations()
            .install(&name, &[prefix], &[])
            .wait()
            .await;
        result.unwrap();
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_for_hook = attempts.clone();
        resources.route_cleanup_hook = Some(Arc::new(move || {
            (attempts_for_hook.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0).then(|| {
                platform::PlatformError::Command("injected transient cleanup failure".into())
            })
        }));
        resources.cleanup_until_complete().await;

        assert_eq!(attempts.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(resources.tun_device.is_none());
        assert!(resources.overlay_routes.read().await.prefixes().is_empty());
        assert!(has_route_via(&handle, prefix, administrator).await);
        assert!(
            resources
                .last_cleanup_error()
                .is_some_and(|error| error.contains("injected transient cleanup failure"))
        );
        connection_task.abort();
    }
}
