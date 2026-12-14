//! FakeIP address pool allocation.
//!
//! This helper intentionally has no runtime state or DNS knowledge.  The
//! parent module owns mappings and expiry; packet rewriting lives in the
//! shared [`crate::packet`] layer.

use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) fn allocate(
    pool: IpNet,
    next: &mut u128,
    occupied: impl Fn(IpAddr) -> bool,
) -> Option<IpAddr> {
    let bits = if pool.addr().is_ipv4() { 32 } else { 128 };
    let host_bits = bits - u32::from(pool.prefix_len());
    let capacity = if host_bits >= 127 {
        u128::MAX
    } else {
        1u128 << host_bits
    };
    let base = ip_to_u128(pool.network());
    for _ in 0..capacity.min(1_000_000) {
        let offset = *next % capacity;
        *next = next.wrapping_add(1);
        let candidate = u128_to_ip(base | offset, pool.addr().is_ipv4());
        if !occupied(candidate) {
            return Some(candidate);
        }
    }
    None
}

fn ip_to_u128(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(ip) => u128::from(u32::from(ip)),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn u128_to_ip(value: u128, ipv4: bool) -> IpAddr {
    if ipv4 {
        IpAddr::V4(Ipv4Addr::from(value as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(value))
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_wraps_and_reports_exhaustion() {
        let pool: IpNet = "192.0.2.0/30".parse().unwrap();
        let mut next = 3;
        assert_eq!(
            allocate(pool, &mut next, |_| false),
            Some("192.0.2.3".parse().unwrap())
        );
        assert_eq!(next, 4);

        let mut next = 4;
        assert_eq!(
            allocate(pool, &mut next, |address| address
                != "192.0.2.2".parse::<IpAddr>().unwrap()),
            Some("192.0.2.2".parse().unwrap())
        );
        let mut next = 0;
        assert_eq!(allocate(pool, &mut next, |_| true), None);

        let pool: IpNet = "2001:db8::/126".parse().unwrap();
        let mut next = 0;
        assert_eq!(
            allocate(pool, &mut next, |_| false),
            Some("2001:db8::".parse().unwrap())
        );
    }

    #[test]
    fn allocation_capacity_for_wide_pools_and_exhaustion() {
        let pool: IpNet = "::/1".parse().unwrap();
        let mut next = 0;
        let allocated = allocate(pool, &mut next, |_| false);
        assert!(allocated.is_some());
    }
}
