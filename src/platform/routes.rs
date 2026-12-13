//! Overlay route ownership at the platform boundary.
//!
//! Linux uses rtnetlink in the parent implementation; macOS retains its
//! platform route invocation here. Callers only depend on this small route
//! lifecycle surface.

use super::PlatformError;
#[cfg(target_os = "macos")]
use super::run_checked;
use ipnet::IpNet;
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UnderlayRoute {
    pub(super) endpoint: IpAddr,
    pub(super) gateway: IpAddr,
    pub(super) output_interface: u32,
}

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
    #[doc(hidden)]
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    #[doc(hidden)]
    pub fn extend(&mut self, other: Self) {
        for route in other.routes {
            if !self.routes.contains(&route) {
                self.routes.push(route);
            }
        }
    }
}

/// Overlay prefixes installed by Tinect and the administrator routes they
/// displaced. On non-Linux systems replacements remain empty because route
/// installation uses exclusive add semantics.
#[derive(Debug, Default, Clone)]
pub struct OverlayRouteOwnership {
    pub(super) prefixes: Vec<IpNet>,
    #[cfg(target_os = "linux")]
    pub(super) predecessors:
        std::collections::HashMap<IpNet, Vec<rtnetlink::packet_route::route::RouteMessage>>,
    #[cfg(target_os = "linux")]
    pub(super) delete_pending: std::collections::HashSet<IpNet>,
}

impl OverlayRouteOwnership {
    pub fn take(&mut self, selected: &std::collections::HashSet<IpNet>) -> Self {
        let (taken, remaining) = self
            .prefixes
            .iter()
            .copied()
            .partition::<Vec<_>, _>(|prefix| selected.contains(prefix));
        self.prefixes = remaining;
        #[cfg(target_os = "linux")]
        let predecessors = taken
            .iter()
            .map(|prefix| {
                (
                    *prefix,
                    self.predecessors.remove(prefix).unwrap_or_default(),
                )
            })
            .collect();
        #[cfg(target_os = "linux")]
        let delete_pending = taken
            .iter()
            .filter(|prefix| self.delete_pending.contains(*prefix))
            .copied()
            .collect::<std::collections::HashSet<_>>();
        #[cfg(target_os = "linux")]
        for prefix in &taken {
            self.delete_pending.remove(prefix);
        }
        Self {
            prefixes: taken,
            #[cfg(target_os = "linux")]
            predecessors,
            #[cfg(target_os = "linux")]
            delete_pending,
        }
    }

    pub fn extend(&mut self, other: Self) {
        self.prefixes.extend(other.prefixes);
        self.prefixes.sort_unstable();
        self.prefixes.dedup();
        #[cfg(target_os = "linux")]
        {
            self.predecessors.extend(other.predecessors);
            self.delete_pending.extend(other.delete_pending);
        }
    }

    #[doc(hidden)]
    pub fn prefixes(&self) -> &[IpNet] {
        &self.prefixes
    }

    #[doc(hidden)]
    pub fn owns_prefix(&self, prefix: &IpNet) -> bool {
        self.prefixes.contains(prefix)
    }

    /// Whether the kernel still needs Tinect's route removed. Restoration-only
    /// debt is not an active route and must be cleaned before reinstalling.
    #[doc(hidden)]
    pub fn needs_tun_delete(&self, prefix: &IpNet) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.delete_pending.contains(prefix)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.owns_prefix(prefix)
        }
    }

    /// A failed installation can leave routes that were never committed to
    /// the active route set. Retry their cleanup before reinstalling them, so
    /// the fresh snapshot cannot mistake our own route for an administrator's.
    #[doc(hidden)]
    pub fn has_uncommitted(&self, active: &std::collections::HashSet<IpNet>) -> bool {
        self.prefixes.iter().any(|prefix| !active.contains(prefix))
    }

    #[doc(hidden)]
    pub fn take_uncommitted(&mut self, active: &std::collections::HashSet<IpNet>) -> Self {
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

/// Selects only underlay endpoints for which the host has a matching default
/// gateway.  Keeping this decision separate from rtnetlink construction makes
/// route ownership testable without changing the host routing table.
#[cfg(target_os = "linux")]
pub(super) fn underlay_routes(
    underlay: &[IpAddr],
    ipv4_default: Option<(Ipv4Addr, u32)>,
    ipv6_default: Option<(Ipv6Addr, u32)>,
) -> Vec<UnderlayRoute> {
    underlay
        .iter()
        .filter(|endpoint| !endpoint.is_loopback())
        .filter_map(|endpoint| match (endpoint, ipv4_default, ipv6_default) {
            (IpAddr::V4(endpoint), Some((gateway, output_interface)), _) => Some(UnderlayRoute {
                endpoint: IpAddr::V4(*endpoint),
                gateway: IpAddr::V4(gateway),
                output_interface,
            }),
            (IpAddr::V6(endpoint), _, Some((gateway, output_interface))) => Some(UnderlayRoute {
                endpoint: IpAddr::V6(*endpoint),
                gateway: IpAddr::V6(gateway),
                output_interface,
            }),
            _ => None,
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn route_network(prefix: &IpNet) -> String {
    if prefix.prefix_len() == 0 {
        "default".to_owned()
    } else {
        prefix.to_string()
    }
}

#[cfg(target_os = "macos")]
fn macos_route_args(action: &str, tun_name: &str, prefix: &IpNet) -> Vec<String> {
    let mut args = vec!["-n".into(), action.into()];
    if prefix.addr().is_ipv6() {
        args.push("-inet6".into());
    }
    args.extend([
        "-net".into(),
        route_network(prefix),
        "-interface".into(),
        tun_name.into(),
    ]);
    args
}

#[cfg(target_os = "macos")]
fn macos_route_output_has_exact_host(output: &[u8], endpoint: IpAddr) -> bool {
    let output = String::from_utf8_lossy(output);
    let destination_matches = output.lines().any(|line| {
        line.trim()
            .strip_prefix("destination: ")
            .is_some_and(|destination| destination == endpoint.to_string())
    });
    let is_host = output.lines().any(|line| {
        line.trim().strip_prefix("flags: ").is_some_and(|flags| {
            flags
                .trim_matches(['<', '>'])
                .split(',')
                .any(|flag| flag == "HOST")
        })
    });
    destination_matches && is_host
}

#[cfg(target_os = "macos")]
fn macos_has_exact_host_route(endpoint: IpAddr) -> Result<bool, PlatformError> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", &endpoint.to_string()])
        .output()
        .map_err(|error| PlatformError::Command(error.to_string()))?;
    Ok(output.status.success() && macos_route_output_has_exact_host(&output.stdout, endpoint))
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
    #[cfg(target_os = "linux")]
    {
        super::linux_install_overlay_routes(tun_name, prefixes, underlay, ownership).await
    }
    #[cfg(target_os = "macos")]
    {
        install_macos_overlay_routes(tun_name, prefixes, underlay, ownership)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (tun_name, prefixes, underlay, ownership);
        Err(PlatformError::Unsupported(std::env::consts::OS.into()))
    }
}

#[cfg(target_os = "macos")]
fn install_macos_overlay_routes(
    tun_name: &str,
    prefixes: &[IpNet],
    underlay: &[IpAddr],
    ownership: &mut RouteInstallOwnership,
) -> Result<(), PlatformError> {
    let default = String::from_utf8_lossy(
        &std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .map_err(|error| PlatformError::Command(error.to_string()))?
            .stdout,
    )
    .into_owned();
    let gateway = default
        .lines()
        .find_map(|line| line.trim().strip_prefix("gateway: "))
        .unwrap_or("");
    for endpoint in underlay.iter().filter(|endpoint| !endpoint.is_loopback()) {
        if !gateway.is_empty() {
            match macos_has_exact_host_route(*endpoint) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => return Err(macos_install_rollback_error(tun_name, ownership, error)),
            }
            if let Err(error) = run_checked(
                "route",
                &["-n", "add", "-host", &endpoint.to_string(), gateway],
            ) {
                return Err(macos_install_rollback_error(tun_name, ownership, error));
            }
            ownership.underlay.routes.push(OwnedUnderlayRoute {
                endpoint: *endpoint,
                gateway: gateway.to_owned(),
                output_interface: 0,
            });
        }
    }
    for prefix in prefixes {
        let args = macos_route_args("add", tun_name, prefix);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        if let Err(error) = delete_macos_route(&args) {
            return Err(macos_install_rollback_error(tun_name, ownership, error));
        }
        ownership.overlay.prefixes.push(*prefix);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_install_rollback_error(
    tun_name: &str,
    ownership: &mut RouteInstallOwnership,
    error: PlatformError,
) -> PlatformError {
    let mut failures = Vec::new();
    if let Err(cleanup) = cleanup_macos_overlay_routes(tun_name, &mut ownership.overlay) {
        failures.push(format!("overlay rollback failed: {cleanup}"));
    }
    let underlay = std::mem::take(&mut ownership.underlay);
    if let Err(cleanup) = cleanup_macos_underlay_routes(&underlay) {
        ownership.underlay = underlay;
        failures.push(format!("underlay rollback failed: {cleanup}"));
    }
    if failures.is_empty() {
        error
    } else {
        PlatformError::Command(format!("{error}; {}", failures.join("; ")))
    }
}

#[cfg(target_os = "macos")]
fn cleanup_macos_overlay_routes(
    tun_name: &str,
    ownership: &mut OverlayRouteOwnership,
) -> Result<(), PlatformError> {
    let mut failures = Vec::new();
    for prefix in ownership.prefixes.iter().rev().copied().collect::<Vec<_>>() {
        let args = macos_route_args("delete", tun_name, &prefix);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        match delete_macos_route(&args) {
            Ok(()) => ownership.prefixes.retain(|owned| *owned != prefix),
            Err(error) => failures.push(error.to_string()),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::Command(failures.join("; ")))
    }
}

/// Removes only the underlay host routes represented by an install token.
/// Overlay prefixes are cleaned independently because they can change while
/// the daemon is running.
pub async fn cleanup_underlay_routes(
    ownership: &UnderlayRouteOwnership,
) -> Result<(), PlatformError> {
    #[cfg(target_os = "linux")]
    {
        super::linux_cleanup_underlay_routes(&ownership.routes).await
    }
    #[cfg(target_os = "macos")]
    {
        cleanup_macos_underlay_routes(ownership)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = ownership;
        Err(PlatformError::Unsupported(std::env::consts::OS.into()))
    }
}

#[cfg(target_os = "macos")]
fn delete_macos_route(args: &[&str]) -> Result<(), PlatformError> {
    let output = std::process::Command::new("route")
        .args(args)
        .output()
        .map_err(|error| PlatformError::Command(error.to_string()))?;
    if output.status.success() || String::from_utf8_lossy(&output.stderr).contains("not in table") {
        return Ok(());
    }
    Err(PlatformError::Command(format!(
        "route {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

#[cfg(target_os = "macos")]
fn cleanup_macos_underlay_routes(ownership: &UnderlayRouteOwnership) -> Result<(), PlatformError> {
    let mut failures = Vec::new();
    for route in ownership.routes.iter().rev() {
        if let Err(error) = delete_macos_route(&[
            "-n",
            "delete",
            "-host",
            &route.endpoint.to_string(),
            &route.gateway,
        ]) {
            failures.push(error.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::Command(failures.join("; ")))
    }
}

/// Cleans a token in place, retaining only the work that still has to be
/// retried. Callers reconcile their logical route set from this residual token.
pub async fn cleanup_owned_overlay_routes(
    tun_name: &str,
    ownership: &mut OverlayRouteOwnership,
) -> Result<(), PlatformError> {
    #[cfg(target_os = "linux")]
    {
        super::linux_cleanup_owned_overlay_routes(tun_name, ownership).await
    }
    #[cfg(target_os = "macos")]
    {
        cleanup_macos_overlay_routes(tun_name, ownership)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (tun_name, ownership);
        Err(PlatformError::Unsupported(std::env::consts::OS.into()))
    }
}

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

#[doc(hidden)]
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

#[doc(hidden)]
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

    #[cfg(target_os = "macos")]
    #[test]
    fn route_network_uses_default_for_zero_length_prefixes() {
        assert_eq!(route_network(&"0.0.0.0/0".parse().unwrap()), "default");
        assert_eq!(
            route_network(&"2001:db8::/32".parse().unwrap()),
            "2001:db8::/32"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_route_arguments_preserve_family_and_interface() {
        assert_eq!(
            macos_route_args("add", "tinect0", &"192.0.2.0/24".parse().unwrap()),
            vec!["-n", "add", "-net", "192.0.2.0/24", "-interface", "tinect0"]
        );
        assert_eq!(
            macos_route_args("delete", "tinect0", &"2001:db8::/32".parse().unwrap()),
            vec![
                "-n",
                "delete",
                "-inet6",
                "-net",
                "2001:db8::/32",
                "-interface",
                "tinect0"
            ]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_route_output_distinguishes_exact_host_from_default_lookup() {
        let endpoint = "192.0.2.10".parse().unwrap();
        assert!(macos_route_output_has_exact_host(
            b"route to: 192.0.2.10\ndestination: 192.0.2.10\ngateway: 192.0.2.1\nflags: <UP,GATEWAY,HOST,STATIC>\n",
            endpoint,
        ));
        assert!(!macos_route_output_has_exact_host(
            b"route to: 192.0.2.10\ndestination: default\ngateway: 192.0.2.1\nflags: <UP,GATEWAY,STATIC>\n",
            endpoint,
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn underlay_routes_match_gateway_family_and_skip_loopback() {
        let underlay = vec![
            "127.0.0.1".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ];
        assert_eq!(
            underlay_routes(
                &underlay,
                Some(("192.0.2.1".parse().unwrap(), 7)),
                Some(("2001:db8::1".parse().unwrap(), 8)),
            ),
            vec![
                UnderlayRoute {
                    endpoint: "192.0.2.10".parse().unwrap(),
                    gateway: "192.0.2.1".parse().unwrap(),
                    output_interface: 7,
                },
                UnderlayRoute {
                    endpoint: "2001:db8::10".parse().unwrap(),
                    gateway: "2001:db8::1".parse().unwrap(),
                    output_interface: 8,
                },
            ]
        );
        assert!(
            underlay_routes(&underlay, None, Some(("2001:db8::1".parse().unwrap(), 8)))
                .iter()
                .all(|route| route.endpoint.is_ipv6())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn underlay_routes_without_matching_default_are_ignored() {
        let underlay = [
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ];
        assert!(underlay_routes(&underlay, None, None).is_empty());
        assert!(
            underlay_routes(&underlay, Some(("192.0.2.1".parse().unwrap(), 7)), None)
                .iter()
                .all(|route| route.endpoint.is_ipv4())
        );
    }
}
