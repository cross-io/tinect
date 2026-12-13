//! Overlay and underlay routes through rtnetlink.

use super::netlink_error;
use crate::platform::{
    PlatformError,
    routes::{OverlayRouteOwnership, OwnedUnderlayRoute, RouteInstallOwnership},
};
use futures_util::TryStreamExt;
use ipnet::IpNet;
use rtnetlink::{RouteMessageBuilder, new_connection};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The main-table route a Tinect overlay route displaced; cleanup restores it.
pub type DisplacedRoute = rtnetlink::packet_route::route::RouteMessage;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnderlayRoute {
    endpoint: IpAddr,
    gateway: IpAddr,
    output_interface: u32,
}

/// Selects only underlay endpoints for which the host has a matching default
/// gateway.  Keeping this decision separate from rtnetlink construction makes
/// route ownership testable without changing the host routing table.
fn underlay_routes(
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

/// Routes are configured through the kernel's stable rtnetlink ABI rather
/// than by parsing or executing the `ip` utility.  Besides making minimal
/// images work, this preserves IPv4/IPv6 default-route information separately.
pub async fn install_overlay_routes(
    tun_name: &str,
    prefixes: &[IpNet],
    underlay: &[IpAddr],
    ownership: &mut RouteInstallOwnership,
) -> Result<(), PlatformError> {
    install_overlay_routes_inner(
        tun_name,
        prefixes,
        underlay,
        ownership,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await
}

async fn install_overlay_routes_inner(
    tun_name: &str,
    prefixes: &[IpNet],
    underlay: &[IpAddr],
    ownership: &mut RouteInstallOwnership,
    #[cfg(test)] rollback_route_failures: Option<&HashSet<IpNet>>,
    #[cfg(test)] rollback_delete_failures: Option<&HashSet<IpNet>>,
) -> Result<(), PlatformError> {
    use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};

    let (connection, handle, _) = new_connection().map_err(netlink_error)?;
    tokio::spawn(connection);
    let tun_index = handle
        .link()
        .get()
        .match_name(tun_name.to_owned())
        .execute()
        .try_next()
        .await
        .map_err(netlink_error)?
        .ok_or_else(|| PlatformError::Command(format!("TUN interface not found: {tun_name}")))?
        .header
        .index as u32;

    let mut ipv4_default = None;
    let mut ipv6_default = None;
    let mut existing_host_routes = HashSet::new();
    let mut main_table_routes = Vec::new();
    let mut routes = handle
        .route()
        .get(rtnetlink::packet_route::route::RouteMessage::default())
        .execute();
    while let Some(route) = routes.try_next().await.map_err(netlink_error)? {
        if route.header.table != 254 {
            continue;
        }
        main_table_routes.push(route.clone());
        let mut gateway = None;
        let mut output_interface = None;
        let mut destination = None;
        for attribute in route.attributes {
            match attribute {
                RouteAttribute::Gateway(RouteAddress::Inet(address)) => {
                    gateway = Some(IpAddr::V4(address))
                }
                RouteAttribute::Gateway(RouteAddress::Inet6(address)) => {
                    gateway = Some(IpAddr::V6(address))
                }
                RouteAttribute::Destination(RouteAddress::Inet(address)) => {
                    destination = Some(IpAddr::V4(address))
                }
                RouteAttribute::Destination(RouteAddress::Inet6(address)) => {
                    destination = Some(IpAddr::V6(address))
                }
                RouteAttribute::Oif(index) => output_interface = Some(index),
                _ => {}
            }
        }
        if matches!(
            (route.header.destination_prefix_length, destination),
            (32, Some(IpAddr::V4(_))) | (128, Some(IpAddr::V6(_)))
        ) {
            existing_host_routes.insert(destination.expect("matched a host destination"));
        }
        if route.header.destination_prefix_length != 0 {
            continue;
        }
        match (gateway, output_interface) {
            (Some(IpAddr::V4(gateway)), Some(output_interface)) => {
                ipv4_default = Some((gateway, output_interface));
            }
            (Some(IpAddr::V6(gateway)), Some(output_interface)) => {
                ipv6_default = Some((gateway, output_interface));
            }
            _ => {}
        }
    }

    let mut planned_underlay = underlay_routes(underlay, ipv4_default, ipv6_default);
    planned_underlay.retain(|route| !existing_host_routes.contains(&route.endpoint));
    planned_underlay.sort_unstable_by_key(|route| route.endpoint);
    planned_underlay.dedup_by_key(|route| route.endpoint);
    for route in planned_underlay {
        match (route.endpoint, route.gateway) {
            (IpAddr::V4(endpoint), IpAddr::V4(gateway)) => {
                if let Err(error) = handle
                    .route()
                    .add(
                        RouteMessageBuilder::<Ipv4Addr>::new()
                            .destination_prefix(endpoint, 32)
                            .gateway(gateway)
                            .output_interface(route.output_interface)
                            .build(),
                    )
                    .execute()
                    .await
                {
                    return Err(rollback_route_install(
                        &handle,
                        netlink_error(error),
                        ownership,
                        #[cfg(test)]
                        (rollback_route_failures.is_some() || rollback_delete_failures.is_some()),
                    )
                    .await);
                }
            }
            (IpAddr::V6(endpoint), IpAddr::V6(gateway)) => {
                if let Err(error) = handle
                    .route()
                    .add(
                        RouteMessageBuilder::<Ipv6Addr>::new()
                            .destination_prefix(endpoint, 128)
                            .gateway(gateway)
                            .output_interface(route.output_interface)
                            .build(),
                    )
                    .execute()
                    .await
                {
                    return Err(rollback_route_install(
                        &handle,
                        netlink_error(error),
                        ownership,
                        #[cfg(test)]
                        (rollback_route_failures.is_some() || rollback_delete_failures.is_some()),
                    )
                    .await);
                }
            }
            _ => unreachable!("underlay route preserves address family"),
        }
        ownership.underlay.routes.push(OwnedUnderlayRoute {
            endpoint: route.endpoint,
            gateway: route.gateway.to_string(),
            output_interface: route.output_interface,
        });
    }

    let mut replacements = prefixes
        .iter()
        .map(|prefix| {
            (
                *prefix,
                main_table_routes
                    .iter()
                    .filter(|route| route_matches_prefix(route, prefix))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        })
        .collect::<std::collections::HashMap<_, _>>();
    for prefix in prefixes {
        let result = match prefix.addr() {
            IpAddr::V4(address) => {
                handle
                    .route()
                    .add(
                        RouteMessageBuilder::<Ipv4Addr>::new()
                            .destination_prefix(address, prefix.prefix_len())
                            .output_interface(tun_index)
                            .build(),
                    )
                    .replace()
                    .execute()
                    .await
            }
            IpAddr::V6(address) => {
                handle
                    .route()
                    .add(
                        RouteMessageBuilder::<Ipv6Addr>::new()
                            .destination_prefix(address, prefix.prefix_len())
                            .output_interface(tun_index)
                            .build(),
                    )
                    .replace()
                    .execute()
                    .await
            }
        };
        if let Err(error) = result {
            let error = netlink_error(error);
            let error = match cleanup_overlay_routes_inner(
                tun_name,
                &mut ownership.overlay,
                #[cfg(test)]
                rollback_route_failures,
                #[cfg(test)]
                rollback_delete_failures,
            )
            .await
            {
                Ok(()) => error,
                Err(cleanup) => {
                    PlatformError::Command(format!("{error}; overlay rollback failed: {cleanup}"))
                }
            };
            return Err(rollback_route_install(
                &handle,
                error,
                ownership,
                #[cfg(test)]
                (rollback_route_failures.is_some() || rollback_delete_failures.is_some()),
            )
            .await);
        }
        ownership.overlay.extend(OverlayRouteOwnership {
            prefixes: vec![*prefix],
            predecessors: std::collections::HashMap::from([(
                *prefix,
                replacements.remove(prefix).unwrap_or_default(),
            )]),
            delete_pending: HashSet::from([*prefix]),
        });
    }
    Ok(())
}

async fn rollback_route_install(
    handle: &rtnetlink::Handle,
    error: PlatformError,
    ownership: &mut RouteInstallOwnership,
    #[cfg(test)] fail_underlay: bool,
) -> PlatformError {
    let rollback_failures = match owned_underlay_routes(&ownership.underlay.routes) {
        Ok(underlay) => {
            #[cfg(test)]
            if fail_underlay {
                return PlatformError::Command(format!(
                    "{error}; delete underlay {}: injected rollback failure",
                    underlay
                        .first()
                        .expect("injected failure requires a route")
                        .endpoint
                ));
            }
            rollback_installed_routes(handle, 0, &[], &underlay).await
        }
        Err(error) => vec![error.to_string()],
    };
    if rollback_failures.is_empty() {
        ownership.underlay = Default::default();
        error
    } else {
        PlatformError::Command(format!("{error}; {}", rollback_failures.join("; ")))
    }
}

fn owned_underlay_routes(
    routes: &[OwnedUnderlayRoute],
) -> Result<Vec<UnderlayRoute>, PlatformError> {
    routes
        .iter()
        .map(|route| {
            Ok(UnderlayRoute {
                endpoint: route.endpoint,
                gateway: route.gateway.parse().map_err(|error| {
                    PlatformError::Command(format!("invalid owned underlay gateway: {error}"))
                })?,
                output_interface: route.output_interface,
            })
        })
        .collect()
}

async fn rollback_installed_routes(
    handle: &rtnetlink::Handle,
    tun_index: u32,
    prefixes: &[IpNet],
    underlay: &[UnderlayRoute],
) -> Vec<String> {
    let mut failures = Vec::new();
    for prefix in prefixes.iter().rev() {
        let result = match prefix.addr() {
            IpAddr::V4(address) => {
                handle
                    .route()
                    .del(
                        RouteMessageBuilder::<Ipv4Addr>::new()
                            .destination_prefix(address, prefix.prefix_len())
                            .output_interface(tun_index)
                            .build(),
                    )
                    .execute()
                    .await
            }
            IpAddr::V6(address) => {
                handle
                    .route()
                    .del(
                        RouteMessageBuilder::<Ipv6Addr>::new()
                            .destination_prefix(address, prefix.prefix_len())
                            .output_interface(tun_index)
                            .build(),
                    )
                    .execute()
                    .await
            }
        };
        if let Err(error) = result
            && !netlink_is_missing(&error)
        {
            failures.push(format!("delete overlay route during rollback: {error}"));
        }
    }
    for route in underlay.iter().rev() {
        let result = match (route.endpoint, route.gateway) {
            (IpAddr::V4(endpoint), IpAddr::V4(gateway)) => {
                handle
                    .route()
                    .del(
                        RouteMessageBuilder::<Ipv4Addr>::new()
                            .destination_prefix(endpoint, 32)
                            .gateway(gateway)
                            .output_interface(route.output_interface)
                            .build(),
                    )
                    .execute()
                    .await
            }
            (IpAddr::V6(endpoint), IpAddr::V6(gateway)) => {
                handle
                    .route()
                    .del(
                        RouteMessageBuilder::<Ipv6Addr>::new()
                            .destination_prefix(endpoint, 128)
                            .gateway(gateway)
                            .output_interface(route.output_interface)
                            .build(),
                    )
                    .execute()
                    .await
            }
            _ => continue,
        };
        if let Err(error) = result
            && !netlink_is_missing(&error)
        {
            failures.push(format!("delete underlay {}: {error}", route.endpoint));
        }
    }
    failures
}

pub async fn cleanup_underlay_routes(underlay: &[OwnedUnderlayRoute]) -> Result<(), PlatformError> {
    let (connection, handle, _) = new_connection().map_err(netlink_error)?;
    tokio::spawn(connection);
    let failures = match owned_underlay_routes(underlay) {
        Ok(underlay) => rollback_installed_routes(&handle, 0, &[], &underlay).await,
        Err(error) => vec![error.to_string()],
    };
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::Command(failures.join("; ")))
    }
}

pub async fn cleanup_owned_overlay_routes(
    tun_name: &str,
    ownership: &mut OverlayRouteOwnership,
) -> Result<(), PlatformError> {
    cleanup_overlay_routes_inner(
        tun_name,
        ownership,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await
}

async fn cleanup_overlay_routes_inner(
    tun_name: &str,
    ownership: &mut OverlayRouteOwnership,
    #[cfg(test)] fail_predecessors: Option<&HashSet<IpNet>>,
    #[cfg(test)] fail_deletions: Option<&HashSet<IpNet>>,
) -> Result<(), PlatformError> {
    let (connection, handle, _) = new_connection().map_err(netlink_error)?;
    tokio::spawn(connection);
    let tun_index = match handle
        .link()
        .get()
        .match_name(tun_name.to_owned())
        .execute()
        .try_next()
        .await
    {
        Ok(link) => link.map(|link| link.header.index),
        Err(error) if link_lookup_is_missing(&error) => None,
        Err(error) => return Err(netlink_error(error)),
    };
    let mut failures = Vec::new();
    for prefix in ownership.prefixes.clone() {
        let deleted = if !ownership.delete_pending.contains(&prefix) {
            true
        } else if let Some(tun_index) = tun_index {
            #[cfg(test)]
            if fail_deletions.is_some_and(|prefixes| prefixes.contains(&prefix)) {
                failures.push(format!(
                    "delete overlay {prefix}: injected rollback failure"
                ));
                continue;
            }
            let result = match prefix.addr() {
                IpAddr::V4(address) => {
                    handle
                        .route()
                        .del(
                            RouteMessageBuilder::<Ipv4Addr>::new()
                                .destination_prefix(address, prefix.prefix_len())
                                .output_interface(tun_index)
                                .build(),
                        )
                        .execute()
                        .await
                }
                IpAddr::V6(address) => {
                    handle
                        .route()
                        .del(
                            RouteMessageBuilder::<Ipv6Addr>::new()
                                .destination_prefix(address, prefix.prefix_len())
                                .output_interface(tun_index)
                                .build(),
                        )
                        .execute()
                        .await
                }
            };
            match result {
                Ok(()) => true,
                Err(error) if netlink_is_missing(&error) => true,
                Err(error) => {
                    failures.push(format!("delete overlay {prefix}: {error}"));
                    false
                }
            }
        } else {
            // Removing a TUN also removes its attached routes. Restoration
            // must still proceed rather than waiting forever for that TUN.
            true
        };
        if !deleted {
            continue;
        }
        ownership.delete_pending.remove(&prefix);
        let predecessors = ownership.predecessors.remove(&prefix).unwrap_or_default();
        #[cfg(test)]
        let mut injected_failure =
            fail_predecessors.is_some_and(|prefixes| prefixes.contains(&prefix));
        let mut remaining = Vec::new();
        for route in predecessors.into_iter().rev() {
            // Keep the persistent route flags from the kernel snapshot;
            // stripping ONLINK can make the original gateway invalid.
            let original = route.clone();
            // Exercise a real netlink error only for the first restored route
            // in the isolated test netns; production preserves every route.
            #[cfg(test)]
            let route = if std::mem::take(&mut injected_failure) {
                let mut route = route;
                route.attributes.retain(|attribute| {
                    !matches!(
                        attribute,
                        rtnetlink::packet_route::route::RouteAttribute::Oif(_)
                    )
                });
                route
                    .attributes
                    .push(rtnetlink::packet_route::route::RouteAttribute::Oif(
                        u32::MAX,
                    ));
                route
            } else {
                route
            };
            if let Err(error) = handle.route().add(route).execute().await
                && !netlink_route_exists(&error)
            {
                failures.push(format!("restore predecessor for {prefix}: {error}"));
                remaining.push(original);
            }
        }
        if !remaining.is_empty() {
            ownership.predecessors.insert(prefix, remaining);
        }
        if !ownership.delete_pending.contains(&prefix)
            && !ownership.predecessors.contains_key(&prefix)
        {
            ownership.prefixes.retain(|owned| *owned != prefix);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(PlatformError::Command(failures.join("; ")))
    }
}

fn netlink_is_missing(error: &rtnetlink::Error) -> bool {
    matches!(error, rtnetlink::Error::NetlinkError(message)
        if matches!(message.code.map(|code| code.get()),
            Some(code) if code == -libc::ESRCH || code == -libc::ENODEV))
}

fn link_lookup_is_missing(error: &rtnetlink::Error) -> bool {
    netlink_is_missing(error)
        || matches!(error, rtnetlink::Error::NetlinkError(message)
            if message.code.map(|code| code.get()) == Some(-libc::ERANGE))
}

fn netlink_route_exists(error: &rtnetlink::Error) -> bool {
    matches!(error, rtnetlink::Error::NetlinkError(message)
        if message.code.map(|code| code.get()) == Some(-libc::EEXIST))
}

fn route_matches_prefix(
    route: &rtnetlink::packet_route::route::RouteMessage,
    prefix: &IpNet,
) -> bool {
    use rtnetlink::packet_route::{
        AddressFamily,
        route::{RouteAddress, RouteAttribute},
    };
    let expected_family = match prefix.addr() {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    if route.header.table != 254
        || route.header.address_family != expected_family
        || route.header.destination_prefix_length != prefix.prefix_len()
    {
        return false;
    }
    let destination = route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Destination(address) => Some(address),
            _ => None,
        });
    match (prefix.addr(), prefix.prefix_len(), destination) {
        (IpAddr::V4(_), 0, None) | (IpAddr::V6(_), 0, None) => true,
        (IpAddr::V4(expected), _, Some(RouteAddress::Inet(actual))) => *actual == expected,
        (IpAddr::V6(expected), _, Some(RouteAddress::Inet6(actual))) => *actual == expected,
        _ => false,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{
        cleanup_overlay_routes, cleanup_underlay_routes, configure_tun_addresses, create_tun,
        test_tun,
    };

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

    #[test]
    fn predecessor_default_route_matching_preserves_address_families() {
        let mut ipv4 = rtnetlink::packet_route::route::RouteMessage::default();
        ipv4.header.address_family = rtnetlink::packet_route::AddressFamily::Inet;
        ipv4.header.table = 254;
        let mut ipv6 = ipv4.clone();
        ipv6.header.address_family = rtnetlink::packet_route::AddressFamily::Inet6;
        assert!(route_matches_prefix(&ipv4, &"0.0.0.0/0".parse().unwrap()));
        assert!(!route_matches_prefix(&ipv4, &"::/0".parse().unwrap()));
        assert!(!route_matches_prefix(&ipv6, &"0.0.0.0/0".parse().unwrap()));
        assert!(route_matches_prefix(&ipv6, &"::/0".parse().unwrap()));
    }

    /// Dumps main-table routes the way `install_overlay_routes` sees
    /// them: (destination prefix length, destination, gateway, interface).
    async fn main_table_routes(
        handle: &rtnetlink::Handle,
    ) -> Vec<(u8, Option<IpAddr>, Option<IpAddr>, Option<u32>)> {
        use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute};

        let mut result = Vec::new();
        let mut routes = handle
            .route()
            .get(rtnetlink::packet_route::route::RouteMessage::default())
            .execute();
        while let Some(route) = routes.try_next().await.unwrap() {
            if route.header.table != 254 {
                continue;
            }
            let mut gateway = None;
            let mut destination = None;
            let mut output_interface = None;
            for attribute in route.attributes {
                match attribute {
                    RouteAttribute::Gateway(RouteAddress::Inet(address)) => {
                        gateway = Some(IpAddr::V4(address))
                    }
                    RouteAttribute::Gateway(RouteAddress::Inet6(address)) => {
                        gateway = Some(IpAddr::V6(address))
                    }
                    RouteAttribute::Destination(RouteAddress::Inet(address)) => {
                        destination = Some(IpAddr::V4(address))
                    }
                    RouteAttribute::Destination(RouteAddress::Inet6(address)) => {
                        destination = Some(IpAddr::V6(address))
                    }
                    RouteAttribute::Oif(index) => output_interface = Some(index),
                    _ => {}
                }
            }
            result.push((
                route.header.destination_prefix_length,
                destination,
                gateway,
                output_interface,
            ));
        }
        result
    }

    async fn test_link_index(handle: &rtnetlink::Handle, name: &str) -> u32 {
        handle
            .link()
            .get()
            .match_name(name.to_owned())
            .execute()
            .try_next()
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("link {name} must exist in the test namespace"))
            .header
            .index
    }

    async fn add_default_route(handle: &rtnetlink::Handle, gateway: IpAddr, index: u32) {
        match gateway {
            IpAddr::V4(gateway) => handle
                .route()
                .add(
                    RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                        .gateway(gateway)
                        .output_interface(index)
                        .build(),
                )
                .execute()
                .await
                .unwrap(),
            IpAddr::V6(gateway) => handle
                .route()
                .add(
                    RouteMessageBuilder::<std::net::Ipv6Addr>::new()
                        .gateway(gateway)
                        .output_interface(index)
                        .build(),
                )
                .execute()
                .await
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn overlay_routes_pin_underlay_gateways_and_release_owned_routes() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let device = create_tun(&test_tun("tincovrt1", &["10.99.0.1/24"])).unwrap();
        configure_tun_addresses(
            "tincovrt1",
            &[
                "10.99.0.1/24".parse().unwrap(),
                "fd99::1/64".parse().unwrap(),
            ],
        )
        .await
        .unwrap();

        let (connection, handle, _) = new_connection().unwrap();
        let task = tokio::spawn(connection);
        let index = test_link_index(&handle, "tincovrt1").await;
        add_default_route(&handle, "10.99.0.2".parse().unwrap(), index).await;
        add_default_route(&handle, "fd99::2".parse().unwrap(), index).await;
        // An administrator-owned host route must be detected and left alone.
        handle
            .route()
            .add(
                RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                    .destination_prefix("198.51.100.7".parse().unwrap(), 32)
                    .gateway("10.99.0.2".parse().unwrap())
                    .output_interface(index)
                    .build(),
            )
            .execute()
            .await
            .unwrap();

        let prefixes: Vec<IpNet> = vec![
            "0.0.0.0/0".parse().unwrap(),
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let administrator_index = test_link_index(&handle, "lo").await;
        handle
            .route()
            .add(
                RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                    .destination_prefix("192.0.2.0".parse().unwrap(), 24)
                    .output_interface(administrator_index)
                    .build(),
            )
            .execute()
            .await
            .unwrap();
        let underlay: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::99".parse().unwrap(),
            "198.51.100.7".parse().unwrap(),
        ];
        let mut ownership = RouteInstallOwnership::default();
        install_overlay_routes("tincovrt1", &prefixes, &underlay, &mut ownership)
            .await
            .unwrap();
        let owned = ownership
            .underlay
            .routes
            .iter()
            .map(|route| route.endpoint)
            .collect::<HashSet<_>>();
        assert_eq!(
            owned,
            HashSet::from([
                "203.0.113.10".parse().unwrap(),
                "2001:db8::99".parse().unwrap(),
            ])
        );
        let routes = main_table_routes(&handle).await;
        assert!(routes.contains(&(
            32,
            Some("203.0.113.10".parse().unwrap()),
            Some("10.99.0.2".parse().unwrap()),
            Some(index)
        )));
        assert!(routes.contains(&(
            128,
            Some("2001:db8::99".parse().unwrap()),
            Some("fd99::2".parse().unwrap()),
            Some(index)
        )));
        assert!(routes.contains(&(24, Some("192.0.2.0".parse().unwrap()), None, Some(index))));
        assert!(routes.contains(&(32, Some("2001:db8::".parse().unwrap()), None, Some(index))));

        // A second install sees the pinned host routes and owns nothing new.
        let mut second = RouteInstallOwnership::default();
        install_overlay_routes("tincovrt1", &prefixes, &underlay, &mut second)
            .await
            .unwrap();
        assert!(second.underlay.routes.is_empty());

        // Rollback deletes the overlay prefixes; an entry whose endpoint and
        // gateway families disagree is skipped defensively.
        let mixed = UnderlayRoute {
            endpoint: "192.0.2.222".parse().unwrap(),
            gateway: "2001:db8::1".parse().unwrap(),
            output_interface: index,
        };
        rollback_installed_routes(&handle, index, &prefixes, &[mixed]).await;
        let routes = main_table_routes(&handle).await;
        assert!(!routes.contains(&(24, Some("192.0.2.0".parse().unwrap()), None, Some(index))));
        assert!(!routes.contains(&(32, Some("2001:db8::".parse().unwrap()), None, Some(index))));

        cleanup_underlay_routes(&ownership.underlay).await.unwrap();
        let routes = main_table_routes(&handle).await;
        assert!(!routes.contains(&(
            32,
            Some("203.0.113.10".parse().unwrap()),
            Some("10.99.0.2".parse().unwrap()),
            Some(index)
        )));
        assert!(!routes.contains(&(
            128,
            Some("2001:db8::99".parse().unwrap()),
            Some("fd99::2".parse().unwrap()),
            Some(index)
        )));
        // The pre-existing administrator route survives cleanup.
        assert!(routes.contains(&(
            32,
            Some("198.51.100.7".parse().unwrap()),
            Some("10.99.0.2".parse().unwrap()),
            Some(index)
        )));

        cleanup_overlay_routes("tincovrt1", &ownership.overlay)
            .await
            .unwrap();
        let restored = main_table_routes(&handle).await;
        assert!(restored.contains(&(
            24,
            Some("192.0.2.0".parse().unwrap()),
            None,
            Some(administrator_index)
        )));
        assert!(!restored.contains(&(24, Some("192.0.2.0".parse().unwrap()), None, Some(index))));
        assert!(restored.contains(&(0, None, Some("10.99.0.2".parse().unwrap()), Some(index))));

        // Overlay cleanup tolerates absent routes. A completely absent
        // interface and already-absent routes are idempotent.
        cleanup_overlay_routes("tincovrt1", &ownership.overlay)
            .await
            .unwrap();
        // An empty ownership token remains idempotent without a TUN. A token
        // with unresolved routes cannot be silently discarded on that basis.
        cleanup_overlay_routes("tincovnone", &Default::default())
            .await
            .unwrap();
        cleanup_overlay_routes("tincovnone", &ownership.overlay)
            .await
            .unwrap();
        drop(device);
        task.abort();
    }

    #[tokio::test]
    async fn overlay_route_install_rolls_back_underlay_when_v6_gateway_is_unreachable() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let device = create_tun(&test_tun("tincovrb1", &["10.97.0.1/24"])).unwrap();
        configure_tun_addresses(
            "tincovrb1",
            &[
                "10.97.0.1/24".parse().unwrap(),
                "fd97::1/64".parse().unwrap(),
            ],
        )
        .await
        .unwrap();

        let (connection, handle, _) = new_connection().unwrap();
        let task = tokio::spawn(connection);
        let index = test_link_index(&handle, "tincovrb1").await;
        add_default_route(&handle, "10.97.0.2".parse().unwrap(), index).await;
        add_default_route(&handle, "fd97::2".parse().unwrap(), index).await;
        // Removing the only address covering the IPv6 gateway keeps the
        // default route in the table but makes new routes through it
        // unreachable.
        handle
            .address()
            .del(
                rtnetlink::AddressMessageBuilder::<std::net::Ipv6Addr>::new()
                    .index(index)
                    .address("fd97::1".parse().unwrap(), 64)
                    .build(),
            )
            .execute()
            .await
            .unwrap();

        let prefixes: Vec<IpNet> = vec!["192.0.2.0/24".parse().unwrap()];
        let underlay: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::77".parse().unwrap(),
        ];
        let mut ownership = RouteInstallOwnership::default();
        let error = install_overlay_routes("tincovrb1", &prefixes, &underlay, &mut ownership)
            .await
            .unwrap_err();
        assert!(matches!(error, PlatformError::Command(_)));
        // The IPv4 underlay route installed before the failure was rolled
        // back, and no overlay prefix was installed.
        let routes = main_table_routes(&handle).await;
        assert!(!routes.contains(&(
            32,
            Some("203.0.113.10".parse().unwrap()),
            Some("10.97.0.2".parse().unwrap()),
            Some(index)
        )));
        assert!(!routes.contains(&(24, Some("192.0.2.0".parse().unwrap()), None, Some(index))));
        drop(device);
        task.abort();
    }

    #[tokio::test]
    async fn overlay_route_install_rolls_back_when_v4_underlay_gateway_is_unreachable() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let device = create_tun(&test_tun("tincovrb2", &["10.96.0.1/24"])).unwrap();

        let (connection, handle, _) = new_connection().unwrap();
        let task = tokio::spawn(connection);
        let index = test_link_index(&handle, "tincovrb2").await;
        add_default_route(&handle, "10.96.0.2".parse().unwrap(), index).await;
        // Deleting the connected route without touching the address keeps the
        // default route in the table but makes its gateway unreachable. The
        // delete must carry the exact kernel message, so fetch it first.
        let mut routes = handle
            .route()
            .get(rtnetlink::packet_route::route::RouteMessage::default())
            .execute();
        let mut connected = None;
        while let Some(route) = routes.try_next().await.unwrap() {
            let is_connected = route.header.destination_prefix_length == 24
                && route.attributes.iter().any(|attribute| {
                    matches!(
                        attribute,
                        rtnetlink::packet_route::route::RouteAttribute::Destination(
                            rtnetlink::packet_route::route::RouteAddress::Inet(address)
                        ) if *address == std::net::Ipv4Addr::new(10, 96, 0, 0)
                    )
                });
            if is_connected {
                connected = Some(route);
            }
        }
        handle
            .route()
            .del(connected.expect("the TUN connected route must exist"))
            .execute()
            .await
            .unwrap();

        let prefixes: Vec<IpNet> = vec!["192.0.2.0/24".parse().unwrap()];
        let underlay: Vec<IpAddr> = vec!["203.0.113.10".parse().unwrap()];
        let mut ownership = RouteInstallOwnership::default();
        let error = install_overlay_routes("tincovrb2", &prefixes, &underlay, &mut ownership)
            .await
            .unwrap_err();
        assert!(matches!(error, PlatformError::Command(_)));
        let routes = main_table_routes(&handle).await;
        assert!(!routes.contains(&(
            32,
            Some("203.0.113.10".parse().unwrap()),
            Some("10.96.0.2".parse().unwrap()),
            Some(index)
        )));
        drop(device);
        task.abort();
    }

    #[tokio::test]
    async fn overlay_route_install_rolls_back_prefixes_when_an_overlay_add_fails() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let device = create_tun(&test_tun("tincovrb3", &["10.95.0.1/24"])).unwrap();

        let (connection, handle, _) = new_connection().unwrap();
        let task = tokio::spawn(connection);
        let index = test_link_index(&handle, "tincovrb3").await;
        add_default_route(&handle, "10.95.0.2".parse().unwrap(), index).await;
        // With IPv6 disabled on the TUN the kernel rejects the IPv6 overlay
        // route after the IPv4 underlay and overlay routes were installed.
        std::fs::write("/proc/sys/net/ipv6/conf/tincovrb3/disable_ipv6", "1").unwrap();

        let administrator_index = test_link_index(&handle, "lo").await;
        handle
            .route()
            .add(
                RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                    .destination_prefix("192.0.2.0".parse().unwrap(), 24)
                    .output_interface(administrator_index)
                    .build(),
            )
            .execute()
            .await
            .unwrap();
        let prefixes: Vec<IpNet> = vec![
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let underlay: Vec<IpAddr> = vec!["203.0.113.10".parse().unwrap()];
        let mut ownership = RouteInstallOwnership::default();
        let error = install_overlay_routes("tincovrb3", &prefixes, &underlay, &mut ownership)
            .await
            .unwrap_err();
        assert!(matches!(error, PlatformError::Command(_)));
        // Successful rollback removes the ownership debt as well as the
        // routes. Replaying it must never risk deleting that administrator
        // route through the same interface again.
        assert!(ownership.overlay.prefixes.is_empty());
        assert!(ownership.underlay.routes.is_empty());
        // Both the installed overlay prefix and the underlay host route were
        // rolled back.
        let routes = main_table_routes(&handle).await;
        assert!(!routes.contains(&(24, Some("192.0.2.0".parse().unwrap()), None, Some(index))));
        assert!(!routes.contains(&(
            32,
            Some("203.0.113.10".parse().unwrap()),
            Some("10.95.0.2".parse().unwrap()),
            Some(index)
        )));
        assert!(routes.contains(&(
            24,
            Some("192.0.2.0".parse().unwrap()),
            None,
            Some(administrator_index)
        )));
        drop(device);
        task.abort();
    }

    #[tokio::test]
    async fn cleanup_restores_predecessors_after_tun_is_removed() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let device = create_tun(&test_tun("tincovrdx0", &["10.93.0.1/32"])).unwrap();
        let name = device.name().unwrap();
        let (connection, handle, _) = new_connection().unwrap();
        let task = tokio::spawn(connection);
        let administrator_index = test_link_index(&handle, "lo").await;
        let prefix = "192.0.2.0/24".parse().unwrap();
        handle
            .route()
            .add(
                RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                    .destination_prefix("192.0.2.0".parse().unwrap(), 24)
                    .output_interface(administrator_index)
                    .build(),
            )
            .execute()
            .await
            .unwrap();
        let mut ownership = RouteInstallOwnership::default();
        install_overlay_routes(&name, &[prefix], &[], &mut ownership)
            .await
            .unwrap();

        // The kernel removes routes attached to the deleted interface; it
        // does not remove the administrator route Tinect displaced.
        drop(device);
        cleanup_owned_overlay_routes(&name, &mut ownership.overlay)
            .await
            .unwrap();
        assert!(ownership.overlay.prefixes.is_empty());
        assert!(main_table_routes(&handle).await.contains(&(
            24,
            Some("192.0.2.0".parse().unwrap()),
            None,
            Some(administrator_index)
        )));
        task.abort();
    }

    #[tokio::test]
    async fn failed_install_retains_ownership_when_rollback_also_fails() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let device = create_tun(&test_tun("tincovrf0", &["10.94.0.1/24"])).unwrap();
        let (connection, handle, _) = new_connection().unwrap();
        let task = tokio::spawn(connection);
        let index = test_link_index(&handle, "tincovrf0").await;
        add_default_route(&handle, "10.94.0.2".parse().unwrap(), index).await;
        // The first two prefixes displace administrator routes. The third
        // prefix then fails, forcing cleanup of the partial install.
        std::fs::write("/proc/sys/net/ipv6/conf/tincovrf0/disable_ipv6", "1").unwrap();
        let administrator_gateway: std::net::Ipv4Addr = "10.94.0.254".parse().unwrap();
        let prefix = "192.0.2.0/24".parse().unwrap();
        let restore_only_prefix = "198.51.100.0/24".parse().unwrap();
        let prefixes: Vec<IpNet> = vec![
            prefix,
            restore_only_prefix,
            "2001:db8::/32".parse().unwrap(),
        ];
        for prefix in &prefixes[..2] {
            let IpAddr::V4(address) = prefix.addr() else {
                unreachable!()
            };
            let mut route = RouteMessageBuilder::<std::net::Ipv4Addr>::new()
                .destination_prefix(address, prefix.prefix_len())
                .gateway(administrator_gateway)
                .output_interface(index)
                .build();
            route.header.flags = rtnetlink::packet_route::route::RouteFlags::Onlink;
            handle.route().add(route).execute().await.unwrap();
        }
        let underlay: Vec<IpAddr> = vec!["203.0.113.77".parse().unwrap()];
        let mut ownership = RouteInstallOwnership::default();
        let delete_failures = HashSet::from([prefix]);
        let restore_failures = HashSet::from([restore_only_prefix]);
        let error = install_overlay_routes_inner(
            "tincovrf0",
            &prefixes,
            &underlay,
            &mut ownership,
            Some(&restore_failures),
            Some(&delete_failures),
        )
        .await
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("overlay rollback failed"), "{message}");
        assert!(message.contains("restore predecessor"), "{message}");
        assert!(message.contains("injected rollback failure"), "{message}");
        assert_eq!(ownership.overlay.prefixes.len(), 2);
        assert_eq!(ownership.underlay.routes.len(), 1);
        assert!(ownership.overlay.needs_tun_delete(&prefix));
        assert!(!ownership.overlay.needs_tun_delete(&restore_only_prefix));

        // Failed deletion keeps the Tinect route. Failed restoration has
        // already deleted it, but must retain only the predecessor debt.
        let routes = main_table_routes(&handle).await;
        assert!(routes.contains(&(24, Some("192.0.2.0".parse().unwrap()), None, Some(index))));
        assert!(!routes.contains(&(24, Some("198.51.100.0".parse().unwrap()), None, Some(index))));
        assert!(!routes.contains(&(
            24,
            Some("198.51.100.0".parse().unwrap()),
            Some("10.94.0.254".parse().unwrap()),
            Some(index)
        )));
        assert!(routes.contains(&(
            32,
            Some("203.0.113.77".parse().unwrap()),
            Some("10.94.0.2".parse().unwrap()),
            Some(index)
        )));

        cleanup_owned_overlay_routes("tincovrf0", &mut ownership.overlay)
            .await
            .unwrap();
        cleanup_underlay_routes(&ownership.underlay).await.unwrap();
        let routes = main_table_routes(&handle).await;
        assert!(!routes.contains(&(24, Some("192.0.2.0".parse().unwrap()), None, Some(index))));
        assert!(routes.contains(&(
            24,
            Some("192.0.2.0".parse().unwrap()),
            Some("10.94.0.254".parse().unwrap()),
            Some(index)
        )));
        assert!(routes.contains(&(
            24,
            Some("198.51.100.0".parse().unwrap()),
            Some("10.94.0.254".parse().unwrap()),
            Some(index)
        )));
        assert!(!routes.contains(&(24, Some("198.51.100.0".parse().unwrap()), None, Some(index))));
        assert!(!routes.contains(&(
            32,
            Some("203.0.113.77".parse().unwrap()),
            Some("10.94.0.2".parse().unwrap()),
            Some(index)
        )));
        assert!(ownership.overlay.prefixes.is_empty());
        let mut dumped = handle
            .route()
            .get(rtnetlink::packet_route::route::RouteMessage::default())
            .execute();
        let mut onlink_restored = false;
        while let Some(route) = dumped.try_next().await.unwrap() {
            if route_matches_prefix(&route, &prefix)
                && route.attributes.iter().any(|attribute| {
                    matches!(
                        attribute,
                        rtnetlink::packet_route::route::RouteAttribute::Gateway(
                            rtnetlink::packet_route::route::RouteAddress::Inet(gateway)
                        ) if *gateway == administrator_gateway
                    )
                })
            {
                onlink_restored = route
                    .header
                    .flags
                    .contains(rtnetlink::packet_route::route::RouteFlags::Onlink);
            }
        }
        assert!(onlink_restored, "restoration must preserve ONLINK");
        drop(device);
        task.abort();
    }

    #[tokio::test]
    async fn route_and_tun_operations_fail_cleanly_for_missing_links() {
        let missing_link = "definitely-no-such-tinect-link";
        let addresses = [
            "100.64.0.1/32".parse().unwrap(),
            "2001:db8::1/128".parse().unwrap(),
        ];
        let missing = crate::platform::configure_tun_addresses(missing_link, &addresses)
            .await
            .unwrap_err();
        assert!(!missing.to_string().is_empty());
        let missing = crate::platform::set_tun_mtu(missing_link, 1280)
            .await
            .unwrap_err();
        assert!(!missing.to_string().is_empty());
        assert!(
            install_overlay_routes(
                missing_link,
                &[],
                &[],
                &mut RouteInstallOwnership::default()
            )
            .await
            .is_err()
        );
        cleanup_overlay_routes(missing_link, &OverlayRouteOwnership::default())
            .await
            .expect("an absent interface is idempotent route cleanup");

        let invalid_owned = [OwnedUnderlayRoute {
            endpoint: "192.0.2.1".parse().unwrap(),
            gateway: "not-an-ip".into(),
            output_interface: 0,
        }];
        assert!(
            super::cleanup_underlay_routes(&invalid_owned)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn overlay_routes_install_on_loopback_without_underlay() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let mut ownership = RouteInstallOwnership::default();
        install_overlay_routes(
            "lo",
            &[
                "192.0.2.0/24".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ],
            &[],
            &mut ownership,
        )
        .await
        .unwrap();
        assert!(ownership.underlay.routes.is_empty());
        cleanup_overlay_routes("lo", &ownership.overlay)
            .await
            .unwrap();
    }
}
