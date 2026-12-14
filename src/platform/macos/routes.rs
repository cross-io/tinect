//! Overlay and underlay routes through the `route` utility.

use crate::platform::{
    PlatformError,
    routes::{OverlayRouteOwnership, RouteInstallOwnership},
};
use ipnet::IpNet;
use std::{net::IpAddr, process::Command};

/// macOS installs overlay routes with exclusive add semantics, so Tinect
/// never displaces an administrator route.
pub type DisplacedRoute = std::convert::Infallible;

/// A host route to an underlay endpoint through the default gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnderlayRoute {
    endpoint: IpAddr,
    gateway: String,
}

pub async fn install_overlay_routes(
    tun_name: &str,
    prefixes: &[IpNet],
    underlay: &[IpAddr],
    ownership: &mut RouteInstallOwnership,
) -> Result<(), PlatformError> {
    let default = String::from_utf8_lossy(
        &Command::new("route")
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
            match has_exact_host_route(*endpoint) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => return Err(install_rollback_error(tun_name, ownership, error)),
            }
            if let Err(error) = RouteChange::Add.run(&["-host", &endpoint.to_string(), gateway]) {
                return Err(install_rollback_error(tun_name, ownership, error));
            }
            ownership.underlay.routes.push(UnderlayRoute {
                endpoint: *endpoint,
                gateway: gateway.to_owned(),
            });
        }
    }
    for prefix in prefixes {
        if let Err(error) = RouteChange::Add.run_overlay(tun_name, prefix) {
            return Err(install_rollback_error(tun_name, ownership, error));
        }
        ownership.overlay.prefixes.push(*prefix);
        ownership.overlay.delete_pending.insert(*prefix);
    }
    Ok(())
}

fn install_rollback_error(
    tun_name: &str,
    ownership: &mut RouteInstallOwnership,
    error: PlatformError,
) -> PlatformError {
    let mut failures = Vec::new();
    if let Err(cleanup) = cleanup_overlay_routes(tun_name, &mut ownership.overlay) {
        failures.push(format!("overlay rollback failed: {cleanup}"));
    }
    let underlay = std::mem::take(&mut ownership.underlay);
    if let Err(cleanup) = cleanup_underlay(&underlay.routes) {
        ownership.underlay = underlay;
        failures.push(format!("underlay rollback failed: {cleanup}"));
    }
    if failures.is_empty() {
        error
    } else {
        PlatformError::Command(format!("{error}; {}", failures.join("; ")))
    }
}

pub async fn cleanup_owned_overlay_routes(
    tun_name: &str,
    ownership: &mut OverlayRouteOwnership,
) -> Result<(), PlatformError> {
    cleanup_overlay_routes(tun_name, ownership)
}

fn cleanup_overlay_routes(
    tun_name: &str,
    ownership: &mut OverlayRouteOwnership,
) -> Result<(), PlatformError> {
    let mut failures = Vec::new();
    for prefix in ownership.prefixes.iter().rev().copied().collect::<Vec<_>>() {
        match RouteChange::Delete.run_overlay(tun_name, &prefix) {
            Ok(()) => {
                ownership.prefixes.retain(|owned| *owned != prefix);
                ownership.delete_pending.remove(&prefix);
            }
            Err(error) => failures.push(error.to_string()),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::Command(failures.join("; ")))
    }
}

pub async fn cleanup_underlay_routes(routes: &[UnderlayRoute]) -> Result<(), PlatformError> {
    cleanup_underlay(routes)
}

fn cleanup_underlay(routes: &[UnderlayRoute]) -> Result<(), PlatformError> {
    let mut failures = Vec::new();
    for route in routes.iter().rev() {
        if let Err(error) =
            RouteChange::Delete.run(&["-host", &route.endpoint.to_string(), &route.gateway])
        {
            failures.push(error.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::Command(failures.join("; ")))
    }
}

/// One `route` invocation that adds or deletes a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteChange {
    Add,
    Delete,
}

impl RouteChange {
    fn verb(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Delete => "delete",
        }
    }

    /// Whether a change `route` rejected with `stderr` still leaves the
    /// table as intended: deleting a route that is already gone does, while
    /// an add must always take effect.
    fn is_settled_by(self, stderr: &str) -> bool {
        self == Self::Delete && stderr.contains("not in table")
    }

    /// Runs `route -n <verb> <args>`.
    fn run(self, args: &[&str]) -> Result<(), PlatformError> {
        let output = Command::new("route")
            .args(["-n", self.verb()])
            .args(args)
            .output()
            .map_err(PlatformError::command)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success() || self.is_settled_by(&stderr) {
            return Ok(());
        }
        Err(PlatformError::Command(format!(
            "route -n {} {}: {}",
            self.verb(),
            args.join(" "),
            stderr.trim()
        )))
    }

    /// Changes the route to `prefix` through the TUN `tun_name`.
    fn run_overlay(self, tun_name: &str, prefix: &IpNet) -> Result<(), PlatformError> {
        let args = overlay_route_args(tun_name, prefix);
        self.run(&args.iter().map(String::as_str).collect::<Vec<_>>())
    }
}

fn route_network(prefix: &IpNet) -> String {
    if prefix.prefix_len() == 0 {
        "default".to_owned()
    } else {
        prefix.to_string()
    }
}

fn overlay_route_args(tun_name: &str, prefix: &IpNet) -> Vec<String> {
    let mut args = Vec::new();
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

fn route_output_has_exact_host(output: &[u8], endpoint: IpAddr) -> bool {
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

fn has_exact_host_route(endpoint: IpAddr) -> Result<bool, PlatformError> {
    let output = Command::new("route")
        .args(["-n", "get", &endpoint.to_string()])
        .output()
        .map_err(|error| PlatformError::Command(error.to_string()))?;
    Ok(output.status.success() && route_output_has_exact_host(&output.stdout, endpoint))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_network_uses_default_for_zero_length_prefixes() {
        assert_eq!(route_network(&"0.0.0.0/0".parse().unwrap()), "default");
        assert_eq!(
            route_network(&"2001:db8::/32".parse().unwrap()),
            "2001:db8::/32"
        );
    }

    #[test]
    fn route_arguments_preserve_family_and_interface() {
        assert_eq!(
            overlay_route_args("tinect0", &"192.0.2.0/24".parse().unwrap()),
            vec!["-net", "192.0.2.0/24", "-interface", "tinect0"]
        );
        assert_eq!(
            overlay_route_args("tinect0", &"2001:db8::/32".parse().unwrap()),
            vec!["-inet6", "-net", "2001:db8::/32", "-interface", "tinect0"]
        );
    }

    #[test]
    fn only_deleting_tolerates_a_missing_route() {
        let missing = "route: writing to routing socket: not in table";
        assert!(RouteChange::Delete.is_settled_by(missing));
        assert!(!RouteChange::Add.is_settled_by(missing));
        assert!(!RouteChange::Delete.is_settled_by("route: Operation not permitted"));
    }

    #[test]
    fn route_output_distinguishes_exact_host_from_default_lookup() {
        let endpoint = "192.0.2.10".parse().unwrap();
        assert!(route_output_has_exact_host(
            b"route to: 192.0.2.10\ndestination: 192.0.2.10\ngateway: 192.0.2.1\nflags: <UP,GATEWAY,HOST,STATIC>\n",
            endpoint,
        ));
        assert!(!route_output_has_exact_host(
            b"route to: 192.0.2.10\ndestination: default\ngateway: 192.0.2.1\nflags: <UP,GATEWAY,STATIC>\n",
            endpoint,
        ));
    }
}
