//! Overlay and underlay route ownership at the platform boundary.
//!
//! The ownership tokens and the detached-operation plumbing are shared; the
//! kernel mutations live in the backend. Callers only depend on this small
//! route lifecycle surface.

use super::{PlatformError, imp};
use ipnet::IpNet;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OwnedUnderlayRoute {
    pub(super) endpoint: IpAddr,
    pub(super) gateway: String,
    pub(super) output_interface: u32,
}

/// Exact underlay host routes installed by one successful startup.
///
/// The fields stay private so callers can only return the ownership token to
/// [`cleanup_underlay_routes`]. Existing administrator-owned host routes are
/// never included in this token.
#[derive(Debug, Default, Clone)]
pub struct UnderlayRouteOwnership {
    pub(super) routes: Vec<OwnedUnderlayRoute>,
}

impl UnderlayRouteOwnership {
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    pub fn extend(&mut self, other: Self) {
        for route in other.routes {
            if !self.routes.contains(&route) {
                self.routes.push(route);
            }
        }
    }
}

/// Overlay prefixes installed by Tinect and the administrator routes they
/// displaced. A backend whose route installation uses exclusive add
/// semantics never records a displaced route.
#[derive(Debug, Default, Clone)]
pub struct OverlayRouteOwnership {
    pub(super) prefixes: Vec<IpNet>,
    pub(super) predecessors: HashMap<IpNet, Vec<imp::DisplacedRoute>>,
    /// Prefixes whose Tinect route is still in the kernel. A prefix that only
    /// awaits the restoration of its predecessors is not listed.
    pub(super) delete_pending: HashSet<IpNet>,
}

impl OverlayRouteOwnership {
    pub fn take(&mut self, selected: &HashSet<IpNet>) -> Self {
        let (taken, remaining) = self
            .prefixes
            .iter()
            .copied()
            .partition::<Vec<_>, _>(|prefix| selected.contains(prefix));
        self.prefixes = remaining;
        let predecessors = taken
            .iter()
            .filter_map(|prefix| self.predecessors.remove_entry(prefix))
            .collect();
        let delete_pending = taken
            .iter()
            .filter(|prefix| self.delete_pending.remove(*prefix))
            .copied()
            .collect();
        Self {
            prefixes: taken,
            predecessors,
            delete_pending,
        }
    }

    pub fn extend(&mut self, other: Self) {
        self.prefixes.extend(other.prefixes);
        self.prefixes.sort_unstable();
        self.prefixes.dedup();
        self.predecessors.extend(other.predecessors);
        self.delete_pending.extend(other.delete_pending);
    }

    pub fn prefixes(&self) -> &[IpNet] {
        &self.prefixes
    }

    /// Whether the kernel still needs Tinect's route removed. Restoration-only
    /// debt is not an active route and must be cleaned before reinstalling.
    pub fn needs_tun_delete(&self, prefix: &IpNet) -> bool {
        self.delete_pending.contains(prefix)
    }

    /// A failed installation can leave routes that were never committed to
    /// the active route set. Retry their cleanup before reinstalling them, so
    /// the fresh snapshot cannot mistake our own route for an administrator's.
    pub fn has_uncommitted(&self, active: &HashSet<IpNet>) -> bool {
        self.prefixes.iter().any(|prefix| !active.contains(prefix))
    }

    pub fn take_uncommitted(&mut self, active: &HashSet<IpNet>) -> Self {
        let pending = self
            .prefixes
            .iter()
            .filter(|prefix| !active.contains(*prefix))
            .copied()
            .collect();
        self.take(&pending)
    }
}

/// Resources captured during an installation attempt, including on error.
/// Callers retain this token if installation or its immediate rollback fails.
#[derive(Debug, Default, Clone)]
pub struct RouteInstallOwnership {
    pub underlay: UnderlayRouteOwnership,
    pub overlay: OverlayRouteOwnership,
}

/// Installs imported routes and pins peer underlay endpoints to the existing
/// default gateway before an overlay default route can take effect.
///
/// `ownership` is updated immediately after each successful kernel mutation.
/// On error, an immediate rollback is attempted. The caller must keep any
/// still-recorded ownership and pass it to the ordinary cleanup/retry path.
pub async fn install_overlay_routes(
    tun_name: &str,
    prefixes: &[IpNet],
    underlay: &[IpAddr],
    ownership: &mut RouteInstallOwnership,
) -> Result<(), PlatformError> {
    imp::install_overlay_routes(tun_name, prefixes, underlay, ownership).await
}

/// Removes only the underlay host routes represented by an install token.
/// Overlay prefixes are cleaned independently because they can change while
/// the daemon is running.
pub async fn cleanup_underlay_routes(
    ownership: &UnderlayRouteOwnership,
) -> Result<(), PlatformError> {
    imp::cleanup_underlay_routes(&ownership.routes).await
}

/// Cleans a token in place, retaining only the work that still has to be
/// retried. Callers reconcile their logical route set from this residual token.
pub async fn cleanup_owned_overlay_routes(
    tun_name: &str,
    ownership: &mut OverlayRouteOwnership,
) -> Result<(), PlatformError> {
    imp::cleanup_owned_overlay_routes(tun_name, ownership).await
}

#[cfg(all(test, target_os = "linux"))]
pub async fn cleanup_overlay_routes(
    tun_name: &str,
    ownership: &OverlayRouteOwnership,
) -> Result<(), PlatformError> {
    let mut residual = ownership.clone();
    cleanup_owned_overlay_routes(tun_name, &mut residual).await
}

/// A detached route operation retains its local token on caller cancellation.
/// The watch output lets the resource owner collect the same result when
/// supervised task cancellation interrupts logical reconciliation.
#[derive(Clone)]
pub struct RouteOperation(
    tokio::sync::watch::Receiver<Option<(RouteInstallOwnership, Result<(), PlatformError>)>>,
);

impl RouteOperation {
    pub async fn wait(mut self) -> (RouteInstallOwnership, Result<(), PlatformError>) {
        match self.0.wait_for(Option::is_some).await {
            Ok(output) => output
                .as_ref()
                .cloned()
                .expect("watch predicate guarantees a route result"),
            Err(_) => (
                RouteInstallOwnership::default(),
                Err(PlatformError::Command(
                    "route operation stopped before publishing ownership".into(),
                )),
            ),
        }
    }
}

pub fn spawn_route_install(
    tun_name: &str,
    prefixes: &[IpNet],
    underlay: &[IpAddr],
) -> RouteOperation {
    let tun_name = tun_name.to_owned();
    let prefixes = prefixes.to_vec();
    let underlay = underlay.to_vec();
    let (sender, receiver) = tokio::sync::watch::channel(None);
    tokio::spawn(async move {
        let mut ownership = RouteInstallOwnership::default();
        let result = install_overlay_routes(&tun_name, &prefixes, &underlay, &mut ownership).await;
        let _ = sender.send(Some((ownership, result)));
    });
    RouteOperation(receiver)
}

pub fn spawn_route_cleanup(tun_name: &str, ownership: OverlayRouteOwnership) -> RouteOperation {
    let tun_name = tun_name.to_owned();
    let (sender, receiver) = tokio::sync::watch::channel(None);
    tokio::spawn(async move {
        let mut ownership = RouteInstallOwnership {
            overlay: ownership,
            ..Default::default()
        };
        let result = cleanup_owned_overlay_routes(&tun_name, &mut ownership.overlay).await;
        let _ = sender.send(Some((ownership, result)));
    });
    RouteOperation(receiver)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(value: &str) -> IpNet {
        value.parse().unwrap()
    }

    #[test]
    fn taking_prefixes_moves_their_delete_and_restore_debt() {
        let (first, second) = (prefix("192.0.2.0/24"), prefix("198.51.100.0/24"));
        let mut ownership = OverlayRouteOwnership {
            prefixes: vec![first, second],
            predecessors: HashMap::from([(first, Vec::new())]),
            delete_pending: HashSet::from([first, second]),
        };
        let taken = ownership.take(&HashSet::from([first]));
        assert_eq!(taken.prefixes(), [first]);
        assert!(taken.needs_tun_delete(&first));
        assert!(taken.predecessors.contains_key(&first));
        assert_eq!(ownership.prefixes(), [second]);
        assert!(!ownership.needs_tun_delete(&first));
        assert!(ownership.predecessors.is_empty());

        assert!(ownership.has_uncommitted(&HashSet::new()));
        assert!(!ownership.has_uncommitted(&HashSet::from([second])));
        ownership.extend(taken);
        assert_eq!(ownership.prefixes(), [first, second]);
        assert!(ownership.needs_tun_delete(&first));
        let uncommitted = ownership.take_uncommitted(&HashSet::from([first]));
        assert_eq!(uncommitted.prefixes(), [second]);
    }
}
