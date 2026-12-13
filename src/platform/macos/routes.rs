//! Overlay and underlay routes through the `route` utility.

use super::run_checked;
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
            if let Err(error) = run_checked(
                "route",
                &["-n", "add", "-host", &endpoint.to_string(), gateway],
            ) {
                return Err(install_rollback_error(tun_name, ownership, error));
            }
            ownership.underlay.routes.push(UnderlayRoute {
                endpoint: *endpoint,
                gateway: gateway.to_owned(),
            });
        }
    }
    for prefix in prefixes {
        let args = route_args("add", tun_name, prefix);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        if let Err(error) = delete_route(&args) {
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
        let args = route_args("delete", tun_name, &prefix);
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        match delete_route(&args) {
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
        if let Err(error) = delete_route(&[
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

fn delete_route(args: &[&str]) -> Result<(), PlatformError> {
    let output = Command::new("route")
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

fn route_network(prefix: &IpNet) -> String {
    if prefix.prefix_len() == 0 {
        "default".to_owned()
    } else {
        prefix.to_string()
    }
}

fn route_args(action: &str, tun_name: &str, prefix: &IpNet) -> Vec<String> {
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
            route_args("add", "tinect0", &"192.0.2.0/24".parse().unwrap()),
            vec!["-n", "add", "-net", "192.0.2.0/24", "-interface", "tinect0"]
        );
        assert_eq!(
            route_args("delete", "tinect0", &"2001:db8::/32".parse().unwrap()),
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
