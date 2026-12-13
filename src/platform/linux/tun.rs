//! TUN device setup through the `tun` crate, SIOCETHTOOL, and rtnetlink.

use super::{rtnetlink_error, rtnetlink_handle};
use crate::platform::{PlatformError, TunDevice};
use futures_util::TryStreamExt;
use ipnet::IpNet;
use rtnetlink::{Handle, LinkUnspec};
use std::net::IpAddr;

pub fn configure_tun(
    config: &mut tun::Configuration,
    name: &str,
    _address: IpAddr,
) -> Result<(), PlatformError> {
    config.tun_name(name);
    config.platform_config(|platform| {
        platform.ensure_root_privileges(true);
    });
    Ok(())
}

/// Best-effort: ask the kernel to segment to the TUN MTU instead of handing
/// userspace GSO super-packets. A fresh TUN reports
/// `generic-segmentation-offload: on`; when the ioctl is unsupported
/// (EOPNOTSUPP on some TUN drivers, which expect ethtool-netlink instead) this
/// only warns because the data plane segments TCP super-packets in userspace
/// (see `segment_tcp_gso`). The ioctl path avoids an `ethtool` subprocess
/// dependency where it works.
pub fn prepare_tun(device: &TunDevice) -> Result<(), PlatformError> {
    let name = device.name()?;
    if let Err(error) = disable_tun_offloads(&name) {
        tracing::warn!(tun = %name, error = %error, "TUN offloads could not be disabled; TCP super-packets will be segmented in userspace");
    }
    Ok(())
}

/// Best-effort disabling of GSO/GRO/TSO on a Linux TUN (see [`prepare_tun`]).
///
/// The legacy `SIOCETHTOOL` ioctl is unsupported by some TUN drivers
/// (EOPNOTSUPP); modern `ethtool` uses netlink for these knobs. Failure is
/// therefore non-fatal: the data plane must handle super-packets regardless.
fn disable_tun_offloads(name: &str) -> Result<(), PlatformError> {
    // Linux UAPI (`linux/ethtool.h`): ETHTOOL_SGSO=0x24, ETHTOOL_SGRO=0x2c,
    // ETHTOOL_STSO=0x1f. `libc` does not export these numbers.
    const ETHTOOL_SGSO: u32 = 0x0000_0024;
    const ETHTOOL_SGRO: u32 = 0x0000_002c;
    const ETHTOOL_STSO: u32 = 0x0000_001f;
    #[repr(C)]
    struct EthtoolValue {
        cmd: u32,
        data: u32,
    }
    fn set_one(name: &str, cmd: u32) -> Result<(), PlatformError> {
        // SAFETY: opens a datagram socket for a synchronous ETHTOOL ioctl,
        // issues exactly one `SIOCETHTOOL` with a stack `ethtool_value`,
        // then closes the socket. All pointers stay within their stack
        // frames for the duration of the call.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(PlatformError::Command(format!(
                    "disabling TUN offloads on {name}: socket failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let result = (|| {
                let mut value = EthtoolValue { cmd, data: 0 };
                let mut request: libc::ifreq = std::mem::zeroed();
                let name_bytes = name.as_bytes();
                if name_bytes.len() >= request.ifr_name.len() {
                    return Err(PlatformError::Command(format!(
                        "disabling TUN offloads on {name}: interface name too long"
                    )));
                }
                for (slot, byte) in request.ifr_name.iter_mut().zip(name_bytes.iter()) {
                    *slot = *byte as libc::c_char;
                }
                request.ifr_ifru.ifru_data = std::ptr::addr_of_mut!(value).cast::<libc::c_char>();
                if libc::ioctl(fd, libc::SIOCETHTOOL as _, &mut request) != 0 {
                    return Err(PlatformError::Command(format!(
                        "disabling TUN offloads on {name}: ethtool 0x{cmd:08x} failed: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                Ok(())
            })();
            libc::close(fd);
            result
        }
    }
    // Try every knob even if an earlier one is unsupported: TUN drivers differ
    // in which legacy ioctls they implement, and GRO/TSO are still worth
    // disabling when GSO is not.
    let mut first_error = None;
    for cmd in [ETHTOOL_SGSO, ETHTOOL_SGRO, ETHTOOL_STSO] {
        if let Err(error) = set_one(name, cmd)
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(())
}

pub async fn add_tun_addresses(tun_name: &str, addresses: &[IpNet]) -> Result<(), PlatformError> {
    let handle = rtnetlink_handle()?;
    let tun_index = tun_index(&handle, tun_name).await?;
    for address in addresses {
        handle
            .address()
            .add(tun_index, address.addr(), address.prefix_len())
            .execute()
            .await
            .map_err(rtnetlink_error)?;
    }
    Ok(())
}

pub async fn set_tun_mtu(name: &str, mtu: u16) -> Result<(), PlatformError> {
    let handle = rtnetlink_handle()?;
    let index = tun_index(&handle, name).await?;
    handle
        .link()
        .change(
            LinkUnspec::new_with_index(index)
                .mtu(u32::from(mtu))
                .build(),
        )
        .execute()
        .await
        .map_err(rtnetlink_error)
}

/// The index of the TUN `name`, which must exist.
pub(super) async fn tun_index(handle: &Handle, name: &str) -> Result<u32, PlatformError> {
    find_tun(handle, name)
        .await?
        .ok_or_else(|| PlatformError::Command(format!("TUN interface not found: {name}")))
}

/// The index of the TUN `name`, or `None` when it does not exist.
pub(super) async fn find_tun(handle: &Handle, name: &str) -> Result<Option<u32>, PlatformError> {
    use rtnetlink::Error::NetlinkError;

    let mut links = handle.link().get().match_name(name.to_owned()).execute();
    match links.try_next().await {
        Ok(link) => Ok(link.map(|link| link.header.index)),
        // The kernel answers a lookup by name with ENODEV for an absent link
        // and ERANGE for a name too long to exist.
        Err(NetlinkError(message))
            if matches!(
                message.code.map(|code| -code.get()),
                Some(libc::ENODEV | libc::ESRCH | libc::ERANGE)
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(rtnetlink_error(error)),
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{
        RouteInstallOwnership, cleanup_overlay_routes, configure_tun_addresses, create_tun,
        install_overlay_routes, set_tun_mtu, test_tun,
    };

    #[test]
    fn tun_offload_disable_rejects_bad_interfaces_without_privileges() {
        // Too-long names fail before any ioctl; missing interfaces fail at the
        // ioctl. Neither path needs root, so they run in ordinary CI quality
        // jobs and pin the best-effort error plumbing.
        assert!(disable_tun_offloads("definitely-too-long-tun-name-exceeding-15").is_err());
        assert!(disable_tun_offloads("tincovnone0").is_err());
    }

    #[tokio::test]
    async fn tun_address_and_mtu_operations_use_rtnetlink_successfully() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let device = create_tun(&test_tun("tinectcvplat", &["10.64.0.1/32"])).unwrap();
        let name = device.name().unwrap();
        let addresses = vec![
            "10.64.0.1/32".parse().unwrap(),
            "192.0.2.1/24".parse().unwrap(),
            "198.51.100.1/32".parse().unwrap(),
        ];
        configure_tun_addresses(&name, &addresses).await.unwrap();
        set_tun_mtu(&name, 1400).await.unwrap();

        let prefixes = vec![
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let mut ownership = RouteInstallOwnership::default();
        install_overlay_routes(&name, &prefixes, &[], &mut ownership)
            .await
            .unwrap();
        cleanup_overlay_routes(&name, &ownership.overlay)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn tun_mutations_report_missing_interfaces() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        // rtnetlink resolves the interface by name, and the kernel's ENODEV
        // answer reports the missing TUN.
        let error = set_tun_mtu("tincovnone", 1400).await.unwrap_err();
        assert!(error.to_string().contains("TUN interface not found"));
        let addresses: Vec<IpNet> = vec![
            "100.64.0.1/32".parse().unwrap(),
            "192.0.2.1/32".parse().unwrap(),
        ];
        let error = configure_tun_addresses("tincovnone", &addresses)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("TUN interface not found"));
    }
}
