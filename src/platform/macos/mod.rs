//! macOS backend: `ifconfig` for the utun device, `route` for routes, and PF
//! for exit NAT.
//!
//! The TUN input firewall needs no rules here, and direct fallback is a
//! Linux-only feature that configuration validation rejects on macOS.

mod routes;

pub use routes::{
    DisplacedRoute, cleanup_owned_overlay_routes, cleanup_underlay_routes, install_overlay_routes,
};

use super::{PlatformError, TunDevice, conntrack::ConntrackTuple, forwarding, set_socket_option};
use crate::config::{DirectConfig, TunConfig};
use ipnet::IpNet;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, UdpSocket};
use std::num::NonZeroU32;
use std::process::Command;

pub fn configure_tun(
    config: &mut tun::Configuration,
    name: &str,
    address: IpAddr,
) -> Result<(), PlatformError> {
    if !name.starts_with("utun") {
        return Err(PlatformError::Command(
            "macOS TUN name must be utunN (for example utun0)".into(),
        ));
    }
    config.tun_name(name);
    // `tun` defaults an unspecified macOS utun destination to 10.0.0.255.
    // Besides making `ifconfig` misleading, that creates a phantom
    // point-to-point peer unrelated to the Overlay address.  A Tinect utun is
    // a routed multipoint interface, so use the local address as its harmless
    // P2P peer and let `route_imports` own every usable route explicitly.
    config.destination(address);
    config.platform_config(|platform| {
        platform.enable_routing(false);
    });
    Ok(())
}

pub fn prepare_tun(_device: &TunDevice) -> Result<(), PlatformError> {
    Ok(())
}

pub async fn add_tun_addresses(tun_name: &str, addresses: &[IpNet]) -> Result<(), PlatformError> {
    for prefix in addresses {
        match prefix.addr() {
            IpAddr::V4(address) => {
                let value = address.to_string();
                let netmask = prefix.netmask().to_string();
                run_checked(
                    "ifconfig",
                    &[tun_name, "inet", &value, "netmask", &netmask, "alias"],
                )?;
            }
            IpAddr::V6(address) => {
                let value = format!("{address}/{}", prefix.prefix_len());
                run_checked("ifconfig", &[tun_name, "inet6", &value, "alias"])?;
            }
        }
    }
    Ok(())
}

pub async fn set_tun_mtu(name: &str, mtu: u16) -> Result<(), PlatformError> {
    run_checked("ifconfig", &[name, "mtu", &mtu.to_string()])
}

/// The utun accepts its own traffic without an explicit firewall exception.
pub struct TunInputFirewall;

pub fn apply_tun_input_firewall(_tun: &TunConfig) -> Result<TunInputFirewall, PlatformError> {
    Ok(TunInputFirewall)
}

pub fn cleanup_tun_input_firewall(_state: &TunInputFirewall) -> Result<(), PlatformError> {
    Ok(())
}

/// Direct fallback is Linux-only, so no rules are ever installed.
pub struct DirectFirewall;

pub fn apply_direct_firewall(
    _tun: &TunConfig,
    _direct: Option<&DirectConfig>,
) -> Result<DirectFirewall, PlatformError> {
    Ok(DirectFirewall)
}

pub fn cleanup_direct_firewall(_state: &DirectFirewall) -> Result<(), PlatformError> {
    Ok(())
}

/// Direct fallback is Linux-only, so no rules are ever installed.
pub struct DirectNat;

pub fn apply_direct_nat(
    _tun: &TunConfig,
    _direct: Option<&DirectConfig>,
    _managed_routes: bool,
) -> Result<DirectNat, PlatformError> {
    Ok(DirectNat)
}

pub fn cleanup_direct_nat(_state: &DirectNat) -> Result<(), PlatformError> {
    Ok(())
}

/// The PF NAT anchor owned by an Internet exit.
pub struct ExitNetwork {
    anchor: String,
}

pub fn apply_exit_network(
    tun: &TunConfig,
    forwarded_exit: bool,
) -> Result<ExitNetwork, PlatformError> {
    if forwarded_exit {
        forwarding::require_ip_forwarding(&["net.inet.ip.forwarding", "net.inet6.ip6.forwarding"])?;
    }
    let exit = ExitNetwork {
        anchor: pf_anchor(&tun.name),
    };
    if let Err(error) = install_exit_nat(&exit.anchor, &tun.addresses) {
        let _ = cleanup_exit_network(&exit);
        return Err(error);
    }
    Ok(exit)
}

pub fn cleanup_exit_network(state: &ExitNetwork) -> Result<(), PlatformError> {
    use pfctl::{AnchorKind, PfCtl, RulesetKind};

    let mut pf = PfCtl::new().map_err(PlatformError::command)?;
    let flush = pf
        .flush_rules(&state.anchor, RulesetKind::Nat)
        .map_err(PlatformError::command);
    let remove = pf
        .try_remove_anchor(&state.anchor, AnchorKind::Nat)
        .map_err(PlatformError::command);
    flush.and(remove)
}

fn install_exit_nat(anchor: &str, sources: &[IpNet]) -> Result<(), PlatformError> {
    use pfctl::{
        AnchorKind, Endpoint, Ip, NatEndpoint, NatRuleAction, NatRuleBuilder, PfCtl, RulesetKind,
    };

    let mut pf = PfCtl::new().map_err(PlatformError::command)?;
    pf.try_add_anchor(anchor, AnchorKind::Nat)
        .map_err(PlatformError::command)?;
    pf.flush_rules(anchor, RulesetKind::Nat)
        .map_err(PlatformError::command)?;
    for prefix in sources {
        let prefix = prefix
            .to_string()
            .parse::<pfctl::ipnetwork::IpNetwork>()
            .map_err(PlatformError::command)?;
        let rule = NatRuleBuilder::default()
            .action(NatRuleAction::Nat {
                nat_to: NatEndpoint::interface_address("egress"),
            })
            .interface("egress")
            .from(Endpoint::from(Ip::from(prefix)))
            .build()
            .map_err(PlatformError::command)?;
        pf.add_nat_rule(anchor, &rule)
            .map_err(PlatformError::command)?;
    }
    Ok(())
}

fn pf_anchor(tun_name: &str) -> String {
    format!("com.tinect.{tun_name}")
}

/// The network changes `up` performs before the operator's hooks.
pub fn plan_steps(
    tun: &TunConfig,
    _managed_routes: bool,
    forwarded_exit: bool,
    _direct: Option<(Option<u32>, u16)>,
) -> Vec<Vec<String>> {
    let mut plan = vec![vec!["ifconfig".into(), "utun".into(), "create".into()]];
    if forwarded_exit {
        plan.push(vec![
            "pfctl-rs".into(),
            "install".into(),
            "nat-anchor".into(),
            pf_anchor(&tun.name),
        ]);
    }
    plan
}

/// Direct fallback is Linux-only: no conntrack worker can exist.
#[derive(Clone)]
pub enum ConntrackWorker {}

impl ConntrackWorker {
    pub fn start(_zone: u16) -> Result<Self, PlatformError> {
        Err(PlatformError::Command(
            "direct fallback conntrack is supported only on Linux".into(),
        ))
    }

    pub async fn delete(&self, _tuple: ConntrackTuple, _zone: u16) -> Result<(), PlatformError> {
        match *self {}
    }
}

/// Restricts `socket` to `interface` (`IP_BOUND_IF`).
pub fn bind_socket_interface(socket: &UdpSocket, interface: &str) -> io::Result<()> {
    let name = CString::new(interface).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "carrier_interface cannot contain a NUL byte",
        )
    })?;
    // SAFETY: `name` is a NUL-terminated string.
    let index =
        NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) }).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown carrier interface {interface}"),
            )
        })?;
    set_socket_option(socket, libc::IPPROTO_IP, libc::IP_BOUND_IF, index.get()).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("binding QUIC carrier to interface {interface} failed: {error}"),
        )
    })
}

pub fn set_socket_mark(_: &UdpSocket, _: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "fwmark is supported only on Linux",
    ))
}

fn run_checked(command: &str, args: &[&str]) -> Result<(), PlatformError> {
    let status = Command::new(command)
        .args(args)
        .status()
        .map_err(PlatformError::command)?;
    if status.success() {
        Ok(())
    } else {
        Err(PlatformError::Command(format!(
            "{command} {}",
            args.join(" ")
        )))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{self, test_tun};

    #[test]
    fn socket_interface_binding_rejects_invalid_interfaces() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let error = bind_socket_interface(&socket, "lo\0invalid").unwrap_err();
        assert!(error.to_string().contains("NUL"));
        let error = bind_socket_interface(&socket, "tinect-no-such-interface0").unwrap_err();
        assert!(error.to_string().contains("unknown carrier interface"));
        bind_socket_interface(&socket, "lo0").unwrap();
    }

    fn tun() -> TunConfig {
        test_tun("utun9", &["100.64.0.10/32"])
    }

    #[test]
    fn tun_input_and_direct_firewall_states_are_noops() {
        let direct = DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: Some(0x100),
            conntrack_zone: 32123,
            routes: Vec::new(),
        };
        let input = platform::apply_tun_input_firewall(&tun()).unwrap();
        platform::cleanup_tun_input_firewall(&input).unwrap();
        let firewall = platform::apply_direct_firewall(&tun(), Some(&direct)).unwrap();
        platform::cleanup_direct_firewall(&firewall).unwrap();
        let no_firewall = platform::apply_direct_firewall(&tun(), None).unwrap();
        platform::cleanup_direct_firewall(&no_firewall).unwrap();
        let nat = platform::apply_direct_nat(&tun(), Some(&direct), true).unwrap();
        platform::cleanup_direct_nat(&nat).unwrap();
        let no_nat = platform::apply_direct_nat(&tun(), None, false).unwrap();
        platform::cleanup_direct_nat(&no_nat).unwrap();
    }

    #[tokio::test]
    async fn tun_address_alias_and_mtu_fail_for_missing_interface() {
        let v4_alias: [IpNet; 2] = [
            "100.64.0.1/32".parse().unwrap(),
            "192.0.2.1/32".parse().unwrap(),
        ];
        assert!(
            platform::configure_tun_addresses("utuncov0", &v4_alias)
                .await
                .is_err()
        );
        let v6_alias: [IpNet; 2] = [
            "100.64.0.1/32".parse().unwrap(),
            "2001:db8::1/128".parse().unwrap(),
        ];
        assert!(
            platform::configure_tun_addresses("utuncov0", &v6_alias)
                .await
                .is_err()
        );
        assert!(platform::set_tun_mtu("utuncov0", 1280).await.is_err());
    }

    #[test]
    fn exit_network_install_failure_is_rolled_back_without_privileges() {
        if platform::effective_uid() == 0 {
            // As root the pf anchor install would succeed and mutate host
            // firewall state; only the unprivileged failure path is tested.
            return;
        }
        assert!(platform::apply_exit_network(&tun(), false).is_err());
        assert!(platform::apply_exit_network(&tun(), true).is_err());
    }

    #[test]
    fn nat_anchors_are_isolated_by_effective_tun_name() {
        assert_ne!(pf_anchor("utun7"), pf_anchor("utun8"));
        let plan = platform::network_plan(
            &test_tun("utun7", &["10.64.0.1/32"]),
            true,
            true,
            None,
            None,
            false,
        )
        .unwrap();
        assert!(plan.iter().any(|step| {
            step.as_slice() == ["pfctl-rs", "install", "nat-anchor", "com.tinect.utun7"]
        }));
    }

    #[test]
    fn direct_conntrack_is_rejected() {
        let error = platform::DirectConntrack::open(1).err().unwrap();
        assert!(error.to_string().contains("only on Linux"));
    }

    #[test]
    fn shell_command_helpers_report_success_and_failures() {
        run_checked("true", &[]).unwrap();
        assert!(run_checked("false", &[]).is_err());
        assert!(run_checked("command-that-does-not-exist", &[]).is_err());
    }
}
