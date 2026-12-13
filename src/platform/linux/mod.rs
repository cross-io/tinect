//! Linux backend: rtnetlink for the TUN and routes, nftables (libnftnl over
//! libmnl) for firewall, NAT, and healthy-route sets, ctnetlink for direct
//! fallback conntrack, and raw sockets for the fake-TCP carrier.

mod conntrack;
mod firewall;
mod healthy_set;
mod netlink;
mod nft;
pub mod quicp;
mod routes;
mod tun;

pub use conntrack::ConntrackWorker;
pub use firewall::{
    DirectFirewall, DirectNat, ExitNetwork, TunInputFirewall, apply_direct_firewall,
    apply_direct_nat, apply_exit_network, apply_tun_input_firewall, cleanup_direct_firewall,
    cleanup_direct_nat, cleanup_exit_network, cleanup_tun_input_firewall,
};
pub use healthy_set::HealthyRouteSetManager;
pub use routes::{
    DisplacedRoute, UnderlayRoute, cleanup_owned_overlay_routes, cleanup_underlay_routes,
    install_overlay_routes,
};
pub use tun::{add_tun_addresses, configure_tun, prepare_tun, set_tun_mtu};

use super::{PlatformError, set_socket_option};
use crate::config::TunConfig;
use std::io;
use std::net::UdpSocket;

/// The network changes `up` performs before the operator's hooks.
pub fn plan_steps(
    tun: &TunConfig,
    managed_routes: bool,
    forwarded_exit: bool,
    direct: Option<(Option<u32>, u16)>,
) -> Vec<Vec<String>> {
    fn step(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|&part| part.to_owned()).collect()
    }
    fn nft(object: &str) -> Vec<String> {
        step(&["libnftnl/libmnl", "install", object])
    }

    // An empty name means the kernel allocates one at `up` time; never render
    // a blank device in a reviewable dry-run plan.
    let device = if tun.name.is_empty() {
        "<allocated>"
    } else {
        &tun.name
    };
    let mut plan = vec![step(&["tun", "create", "device", device])];
    if managed_routes {
        plan.push(step(&["rtnetlink", "install", "overlay-routes"]));
    }
    plan.push(nft("tun-input-accept"));
    if forwarded_exit {
        plan.push(nft("exit-nat"));
    }
    if direct.is_some_and(|(fwmark, _)| fwmark.is_some()) {
        plan.push(nft("direct-fallback-prerouting-mark"));
    }
    if let Some((_, zone)) = direct {
        plan.push(step(&[
            "ctnetlink",
            "flush",
            &format!("direct-fallback-zone={zone}"),
        ]));
        plan.push(nft("direct-fallback-conntrack-zone"));
        if managed_routes {
            plan.push(nft("direct-fallback-masquerade"));
        }
    }
    plan
}

/// Marks the packets `socket` sends with `mark` (`SO_MARK`). This requires
/// CAP_NET_ADMIN, which `up` already requires to create the TUN device.
pub fn set_socket_mark(socket: &UdpSocket, mark: u32) -> io::Result<()> {
    set_socket_option(socket, libc::SOL_SOCKET, libc::SO_MARK, mark).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("setting Linux SO_MARK {mark:#x} failed: {error}"),
        )
    })
}

pub fn bind_socket_interface(_: &UdpSocket, interface: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("carrier_interface ({interface}) is supported only on macOS"),
    ))
}

/// Opens an rtnetlink connection driven on the current Tokio runtime.
fn rtnetlink_handle() -> Result<rtnetlink::Handle, PlatformError> {
    let (connection, handle, _) = rtnetlink::new_connection().map_err(rtnetlink_error)?;
    tokio::spawn(connection);
    Ok(handle)
}

fn rtnetlink_error(error: impl std::fmt::Display) -> PlatformError {
    PlatformError::Command(format!("rtnetlink: {error}"))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{effective_uid, network_plan, test_tun};
    use std::os::fd::AsRawFd;

    /// The `SO_MARK` of `socket`.
    pub(super) fn socket_mark(socket: &impl AsRawFd) -> io::Result<u32> {
        let mut mark = 0_u32;
        let mut length = std::mem::size_of::<u32>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                std::ptr::from_mut(&mut mark).cast(),
                &mut length,
            )
        };
        if result == 0 {
            Ok(mark)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[test]
    fn socket_marks_need_privileges_and_reach_the_socket() {
        // Unprivileged callers must see the SO_MARK failure instead of a
        // silently unmarked carrier socket; root verifies the applied value.
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let result = set_socket_mark(&socket, 0x42);
        if effective_uid() == 0 {
            result.unwrap();
            assert_eq!(socket_mark(&socket).unwrap(), 0x42);
        } else {
            assert!(result.unwrap_err().to_string().contains("SO_MARK 0x42"));
        }
    }

    #[test]
    fn socket_interface_binding_is_rejected_off_macos() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let error = bind_socket_interface(&socket, "lo").unwrap_err();
        assert!(error.to_string().contains("supported only on macOS"));
    }

    fn steps(plan: &[&[&str]]) -> Vec<Vec<String>> {
        plan.iter()
            .map(|step| step.iter().map(|&part| part.to_owned()).collect())
            .collect()
    }

    #[test]
    fn network_plan_lists_all_owned_steps_in_order() {
        let tun = test_tun("tinect0", &["100.64.0.10/32"]);
        let plan = network_plan(
            &tun,
            true,
            true,
            Some((Some(0x100), 32123)),
            Some(&["echo up".into()]),
            false,
        )
        .unwrap();
        assert_eq!(
            plan,
            steps(&[
                &["tun", "create", "device", "tinect0"],
                &["rtnetlink", "install", "overlay-routes"],
                &["libnftnl/libmnl", "install", "tun-input-accept"],
                &["libnftnl/libmnl", "install", "exit-nat"],
                &[
                    "libnftnl/libmnl",
                    "install",
                    "direct-fallback-prerouting-mark"
                ],
                &["ctnetlink", "flush", "direct-fallback-zone=32123"],
                &[
                    "libnftnl/libmnl",
                    "install",
                    "direct-fallback-conntrack-zone"
                ],
                &["libnftnl/libmnl", "install", "direct-fallback-masquerade"],
                &["/bin/sh", "-ec", "echo up"],
            ])
        );
    }

    #[test]
    fn network_plan_skips_steps_for_disabled_features() {
        let tun = test_tun("", &["100.64.0.10/32"]);
        let minimal = network_plan(&tun, false, false, None, None, false).unwrap();
        assert_eq!(
            minimal,
            steps(&[
                &["tun", "create", "device", "<allocated>"],
                &["libnftnl/libmnl", "install", "tun-input-accept"],
            ])
        );

        // A zero mark still owns the prerouting rule; only an unset mark
        // skips it. Unmanaged routes skip the owned masquerade.
        let zero_mark = network_plan(&tun, false, false, Some((Some(0), 7)), None, false).unwrap();
        let unmarked = network_plan(&tun, false, false, Some((None, 7)), None, false).unwrap();
        let has = |plan: &[Vec<String>], object: &str| {
            plan.iter()
                .any(|step| step.iter().any(|part| part == object))
        };
        assert!(has(&zero_mark, "direct-fallback-prerouting-mark"));
        assert!(!has(&unmarked, "direct-fallback-prerouting-mark"));
        assert!(has(&unmarked, "direct-fallback-conntrack-zone"));
        assert!(!has(&unmarked, "direct-fallback-masquerade"));
    }
}
