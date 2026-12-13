//! The worker that republishes route bindings when active circuits change.
//!
//! Each round rebuilds the route snapshot and applies it to the healthy-route
//! nft set, the managed overlay routes, the TUN MTU and the TUN router.

use super::network_lifecycle::{ManagedOverlayRoutes, managed_overlay_prefixes};
use super::route_snapshot::build_route_snapshot;
#[cfg(target_os = "linux")]
use super::support::healthy_route_prefixes;
use crate::{
    circuit::lease::CircuitOpenManager,
    config::Config,
    daemon::runtime::{LinkRegistry, SharedTopology},
    dataplane, platform,
};
use std::{collections::HashSet, sync::Arc};
use tokio_util::sync::CancellationToken;

pub(crate) struct RouteRefresh {
    pub(crate) config: Arc<Config>,
    pub(crate) directory: Arc<crate::identity::NodeDirectory>,
    pub(crate) links: LinkRegistry,
    pub(crate) topology: SharedTopology,
    pub(crate) opens: CircuitOpenManager,
    pub(crate) router: dataplane::TunRouter,
    pub(crate) tun_name: String,
    /// Present only when the daemon manages its overlay routes.
    pub(crate) managed_routes: Option<ManagedOverlayRoutes>,
    /// The conservative MTU a TUN starts with before routes are verified.
    pub(crate) initial_tun_mtu: u16,
    #[cfg(target_os = "linux")]
    pub(crate) fake_ip: Option<Arc<crate::fake_ip::FakeIpRuntime>>,
    #[cfg(target_os = "linux")]
    pub(crate) healthy_set: Option<platform::HealthyRouteSetManager>,
}

impl RouteRefresh {
    pub(crate) async fn run(mut self, cancellation: CancellationToken) {
        let initial_tun_mtu = self.initial_tun_mtu;
        let mut applied_tun_mtu = initial_tun_mtu;
        // Start at the conservative initial capacity, then allow the route
        // refresher to raise the interface as soon as every hop reports its
        // usable DATAGRAM limit. The configured MTU remains the user-supplied
        // upper bound; clamping it to `initial_tun_mtu` would permanently
        // strand relay routes at 1097 bytes even when QUICP can safely carry
        // the larger configured packets.
        let configured_tun_mtu = self.config.tun.mtu;
        loop {
            let config = self.config.as_ref();
            let snapshot = build_route_snapshot(
                config,
                &self.directory,
                &self.links,
                &self.topology,
                &self.opens,
            )
            .await;
            #[cfg(target_os = "linux")]
            if let Some(manager) = self.healthy_set.as_mut()
                && let Err(error) =
                    manager.reconcile(&healthy_route_prefixes(&snapshot, self.fake_ip.as_deref()))
            {
                tracing::warn!(error = %error, "failed to synchronize healthy route nft set");
            }
            if let Some(managed_routes) = self.managed_routes.as_mut() {
                let desired = managed_overlay_prefixes(config)
                    .into_iter()
                    .collect::<HashSet<_>>();
                managed_routes.sync(&self.tun_name, desired).await;
            }
            // Use live send budgets for the TUN MTU, not the snapshot-time
            // `route.mtu` copies. A first-hop PMTU drop tightens
            // `send_budget` immediately (and wakes this loop via the active
            // generation); the snapshot copies only catch up after
            // `build_route_snapshot` above. Using the live values keeps the
            // kernel from emitting packets the new budget must drop, which is
            // exactly the window where a fresh SYN would otherwise negotiate
            // an MSS that no longer fits.
            let route_mtu = snapshot
                .all_bindings()
                .map(|route| {
                    u16::try_from(route.send_budget.load(std::sync::atomic::Ordering::Acquire))
                        .unwrap_or(u16::MAX)
                })
                .min();
            // Keep the relay-safe MTU while topology is still converging.
            // Raising back to the configured MTU when routes are temporarily
            // absent would allow oversized GSO packets during reconnect and
            // collapse QUIC cwnd.
            let desired_tun_mtu =
                route_mtu.map_or(initial_tun_mtu, |mtu| mtu.min(configured_tun_mtu));
            #[cfg(target_os = "linux")]
            let fake_ip_overhead = if snapshot.has_healthy_domain_binding() {
                self.fake_ip
                    .as_ref()
                    .map_or(0, |runtime| runtime.max_envelope_len())
            } else {
                0
            };
            #[cfg(not(target_os = "linux"))]
            let fake_ip_overhead = 0;
            let desired_tun_mtu = desired_tun_mtu.saturating_sub(
                u16::try_from(fake_ip_overhead).expect("FakeIP envelope fits in MTU"),
            );
            if desired_tun_mtu != applied_tun_mtu {
                match platform::set_tun_mtu(&self.tun_name, desired_tun_mtu).await {
                    Ok(()) => applied_tun_mtu = desired_tun_mtu,
                    Err(error) => tracing::warn!(
                        tun = %self.tun_name,
                        mtu = desired_tun_mtu,
                        error = %error,
                        "failed to synchronize TUN MTU"
                    ),
                }
            }
            self.router.replace_routes(snapshot).await;
            let connected = self.links.lock().values().cloned().collect::<Vec<_>>();
            for link in connected {
                self.router.attach_link(link);
            }
            let generation = self.opens.active_generation();
            tokio::select! {
                _ = cancellation.cancelled() => return,
                _ = self.opens.wait_active_change(generation) => {}
            }
        }
    }
}
