//! Privileged host networking: the TUN device, routes, firewall and NAT
//! rules, direct-fallback conntrack, and the fake-TCP raw socket.
//!
//! This module is the backend-neutral facade. Exactly one backend is compiled
//! in: `linux` (rtnetlink, nftables, ctnetlink, raw sockets) or `macos`
//! (`ifconfig`, `route`, PF). Both expose the same function signatures, and the
//! facade wraps their resource tokens so callers never name a backend.

use crate::config::{DirectConfig, TunConfig};
use ipnet::IpNet;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use thiserror::Error;

mod conntrack;
mod forwarding;
mod plan;
mod routes;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
compile_error!("Tinect supports only Linux and macOS hosts");

pub use conntrack::{ConntrackFlowKey, DirectConntrack};
pub(crate) use imp::{bind_socket_interface, set_socket_mark};
#[cfg(target_os = "linux")]
pub use linux::{HealthyRouteSetManager, quicp};
pub use plan::{network_plan, run_lifecycle_hooks};
pub use routes::{
    OverlayRouteOwnership, RouteInstallOwnership, RouteOperation, UnderlayRouteOwnership,
    cleanup_owned_overlay_routes, cleanup_underlay_routes, spawn_route_cleanup,
    spawn_route_install,
};
#[cfg(all(test, target_os = "linux"))]
pub use routes::{cleanup_overlay_routes, install_overlay_routes};

#[derive(Debug, Error, Clone)]
pub enum PlatformError {
    #[error("network changes require root privileges")]
    Permission,
    #[error("command failed: {0}")]
    Command(String),
}

impl PlatformError {
    /// A failure described by `error`'s message.
    fn command(error: impl std::fmt::Display) -> Self {
        Self::Command(error.to_string())
    }
}

/// Returns the effective user ID of the current process.
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Sets the socket option `name` at `level` to `value`.
pub(crate) fn set_socket_option<T: Copy>(
    socket: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: T,
) -> io::Result<()> {
    // SAFETY: the kernel reads `size_of::<T>()` bytes from `value`.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Opaque TUN device handle. The dataplane reads and writes packets through
/// this type without ever naming the `tun` crate: only `platform` constructs
/// devices and resolves kernel interface names.
#[derive(Clone)]
pub struct TunDevice {
    inner: Arc<tun::AsyncDevice>,
}

impl TunDevice {
    /// Send one IP packet toward the kernel.
    pub async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.send(buf).await
    }

    /// Receive one IP packet from the kernel.
    pub async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.recv(buf).await
    }

    /// Return the kernel-assigned interface name. Linux may allocate a name
    /// when the configuration leaves it empty, so callers must use this value
    /// for all subsequent route, firewall, hook, and cleanup operations.
    pub fn name(&self) -> Result<String, PlatformError> {
        use tun::AbstractDevice;

        self.inner
            .tun_name()
            .map_err(|error| PlatformError::Command(format!("reading TUN name: {error}")))
    }
}

/// Creates and configures the Layer-3 device itself. Route and firewall
/// manipulation remains separate, so teardown has a clear ownership boundary.
pub fn create_tun(config: &TunConfig) -> Result<TunDevice, PlatformError> {
    if effective_uid() != 0 {
        return Err(PlatformError::Permission);
    }
    let address = config
        .addresses
        .first()
        .ok_or_else(|| PlatformError::Command("TUN requires an address".into()))?;
    let mut tun_config = tun::configure();
    tun_config
        .address(address.addr())
        .netmask(address.netmask())
        .mtu(config.mtu)
        .up();
    imp::configure_tun(&mut tun_config, &config.name, address.addr())?;
    let device = tun::create_as_async(&tun_config)
        .map(|device| TunDevice {
            inner: Arc::new(device),
        })
        .map_err(PlatformError::command)?;
    imp::prepare_tun(&device)?;
    Ok(device)
}

/// Configure every address after the first one. The `tun` crate configures a
/// single address during device creation, while the public configuration
/// deliberately supports both IPv4 and IPv6 addresses on one interface.
pub async fn configure_tun_addresses(
    tun_name: &str,
    addresses: &[IpNet],
) -> Result<(), PlatformError> {
    match addresses {
        [_, additional @ ..] if !additional.is_empty() => {
            imp::add_tun_addresses(tun_name, additional).await
        }
        _ => Ok(()),
    }
}

/// Adjusts an already-created TUN to the currently usable overlay MTU.
///
/// QUIC path discovery can lower the DATAGRAM limit after the TUN has been
/// created. Keeping the interface at its initial MTU would let the kernel
/// emit packets that the active circuit must drop. This operation is owned by
/// the platform layer because it changes host networking state.
pub async fn set_tun_mtu(name: &str, mtu: u16) -> Result<(), PlatformError> {
    imp::set_tun_mtu(name, mtu).await
}

/// Marker for the nftables/PF resources owned by a Tinect Internet exit.
///
/// Host-wide IP forwarding is deliberately not included: it is a system
/// administrator-owned prerequisite, not a daemon lifecycle resource.
pub struct ExitNetworkState(imp::ExitNetwork);

/// Tinect-owned INPUT exceptions for traffic entering its TUN.
/// Kept separate from exit NAT because every local TUN needs it, including
/// nodes that do not provide an Internet exit.
pub struct TunInputFirewallState(imp::TunInputFirewall);

/// Tinect-owned prerouting rules for direct fallback reinjection.
pub struct DirectFirewallState(imp::DirectFirewall);

/// Tinect-owned POSTROUTING masquerade for reinjected fallback packets.
///
/// Kept separate from [`ExitNetworkState`] so the fallback NAT can be installed
/// without an egress ACL, and placed behind the user's own nat rules so custom
/// SNAT/masquerade configurations keep precedence.
pub struct DirectNatState(imp::DirectNat);

/// Installs the default local-delivery rule for a Tinect TUN in a dedicated
/// table, so cleanup cannot affect host-owned rules.
pub fn apply_tun_input_firewall(tun: &TunConfig) -> Result<TunInputFirewallState, PlatformError> {
    imp::apply_tun_input_firewall(tun).map(TunInputFirewallState)
}

pub fn cleanup_tun_input_firewall(state: &TunInputFirewallState) -> Result<(), PlatformError> {
    imp::cleanup_tun_input_firewall(&state.0)
}

pub fn apply_direct_firewall(
    tun: &TunConfig,
    direct: Option<&DirectConfig>,
) -> Result<DirectFirewallState, PlatformError> {
    imp::apply_direct_firewall(tun, direct).map(DirectFirewallState)
}

pub fn cleanup_direct_firewall(state: &DirectFirewallState) -> Result<(), PlatformError> {
    imp::cleanup_direct_firewall(&state.0)
}

/// Installs the directional conntrack-zone plumbing and, with
/// `managed_routes` enabled, the owned POSTROUTING masquerade for direct
/// fallback reinjection.
///
/// The zone rules are always installed when `direct` is configured.
/// The data plane deletes the first-pass zone-zero flow through ctnetlink
/// before reinjection. Assigning the reinjected original direction to an
/// isolated zone ensures it is treated as a NAT first packet even if a late
/// first-pass skb confirms its old flow. This also makes
/// `managed_routes: false` usable with operator-owned masquerade.
///
/// With `managed_routes` enabled the daemon additionally takes ownership of
/// the basic NAT step: reinjected fallback packets carry either a TUN source
/// address or a node-local FakeIP source anchor, so without masquerade their
/// replies cannot come back. Those rules run at priority 150 (after the
/// conventional srcnat chains), so an operator's own SNAT/masquerade rules
/// still take precedence and only unhandled fallback packets hit this
/// fallback.
pub fn apply_direct_nat(
    tun: &TunConfig,
    direct: Option<&DirectConfig>,
    managed_routes: bool,
) -> Result<DirectNatState, PlatformError> {
    imp::apply_direct_nat(tun, direct, managed_routes).map(DirectNatState)
}

pub fn cleanup_direct_nat(state: &DirectNatState) -> Result<(), PlatformError> {
    imp::cleanup_direct_nat(&state.0)
}

/// Forwards and masquerades the traffic an Internet exit receives on `tun`;
/// requires IP forwarding to be enabled.
pub fn apply_exit_network(tun: &TunConfig) -> Result<ExitNetworkState, PlatformError> {
    imp::apply_exit_network(tun).map(ExitNetworkState)
}

pub fn cleanup_exit_network(state: &ExitNetworkState) -> Result<(), PlatformError> {
    imp::cleanup_exit_network(&state.0)
}

/// An enabled TUN configuration named `name` with `addresses`.
#[cfg(test)]
pub(crate) fn test_tun(name: &str, addresses: &[&str]) -> TunConfig {
    TunConfig {
        enabled: true,
        name: name.into(),
        addresses: addresses
            .iter()
            .map(|address| address.parse().unwrap())
            .collect(),
        mtu: 1280,
        clamp_mss: true,
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_tun_requires_root_privileges() {
        if effective_uid() == 0 {
            return;
        }
        let result = create_tun(&test_tun("tinectcov0", &["100.64.0.1/32"]));
        assert!(matches!(result, Err(PlatformError::Permission)));
    }

    #[test]
    fn create_tun_requires_an_address() {
        if effective_uid() != 0 {
            return;
        }
        let Err(error) = create_tun(&test_tun("tinectcov0", &[])) else {
            panic!("create_tun without addresses must fail");
        };
        assert!(error.to_string().contains("requires an address"));
    }

    #[tokio::test]
    async fn a_single_tun_address_needs_no_further_configuration() {
        configure_tun_addresses("unused", &[]).await.unwrap();
        configure_tun_addresses("unused", &["100.64.0.1/32".parse().unwrap()])
            .await
            .unwrap();
    }
}
