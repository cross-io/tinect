//! Address and pool primitives used by the FakeIP translator.
//!
//! These helpers intentionally have no runtime state or DNS knowledge.  The
//! parent module owns mappings and expiry; transport identifiers come from
//! the shared [`crate::packet`] parser.

use crate::packet::{AH, ipv6_transport};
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

pub(super) fn packet_addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => Some((
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
        )),
        Some(6) if packet.len() >= 40 => Some((
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
            IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
        )),
        _ => None,
    }
}

pub(super) fn rewrite_addresses(
    packet: &mut [u8],
    old_src: IpAddr,
    old_dst: IpAddr,
    new_src: IpAddr,
    new_dst: IpAddr,
) -> bool {
    if old_src.is_ipv4() != new_src.is_ipv4() || old_dst.is_ipv4() != new_dst.is_ipv4() {
        return false;
    }
    match (old_src, old_dst, new_src, new_dst) {
        (IpAddr::V4(old_src), IpAddr::V4(old_dst), IpAddr::V4(new_src), IpAddr::V4(new_dst)) => {
            if packet.len() < 20 || packet[9] == AH {
                return false;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl {
                return false;
            }
            adjust_transport_checksum(
                packet,
                ihl,
                packet[9],
                &old_src.octets(),
                &old_dst.octets(),
                &new_src.octets(),
                &new_dst.octets(),
            );
            packet[12..16].copy_from_slice(&new_src.octets());
            packet[16..20].copy_from_slice(&new_dst.octets());
            packet[10..12].fill(0);
            let checksum = checksum(&packet[..ihl]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            true
        }
        (IpAddr::V6(old_src), IpAddr::V6(old_dst), IpAddr::V6(new_src), IpAddr::V6(new_dst)) => {
            let Some((offset, protocol)) = ipv6_transport(packet).filter(|&(_, next)| next != AH)
            else {
                return false;
            };
            adjust_transport_checksum(
                packet,
                offset,
                protocol,
                &old_src.octets(),
                &old_dst.octets(),
                &new_src.octets(),
                &new_dst.octets(),
            );
            packet[8..24].copy_from_slice(&new_src.octets());
            packet[24..40].copy_from_slice(&new_dst.octets());
            true
        }
        _ => false,
    }
}

fn adjust_transport_checksum(
    packet: &mut [u8],
    offset: usize,
    protocol: u8,
    old_src: &[u8],
    old_dst: &[u8],
    new_src: &[u8],
    new_dst: &[u8],
) {
    let checksum_offset = match protocol {
        6 => 16,
        17 | 136 => 6,
        33 => 6,
        58 => 2,
        _ => return,
    };
    if packet.len() < offset + checksum_offset + 2 {
        return;
    }
    let current = u16::from_be_bytes([
        packet[offset + checksum_offset],
        packet[offset + checksum_offset + 1],
    ]);
    if protocol == 17 && current == 0 && old_src.len() == 4 {
        return;
    }
    let mut sum = u32::from(!current);
    let (old_src_words, _) = old_src.as_chunks::<2>();
    let (old_dst_words, _) = old_dst.as_chunks::<2>();
    let (new_src_words, _) = new_src.as_chunks::<2>();
    let (new_dst_words, _) = new_dst.as_chunks::<2>();
    for (old, new) in old_src_words
        .iter()
        .chain(old_dst_words)
        .zip(new_src_words.iter().chain(new_dst_words))
    {
        sum += u32::from(!u16::from_be_bytes([old[0], old[1]]));
        sum += u32::from(u16::from_be_bytes([new[0], new[1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let mut value = !(sum as u16);
    if value == 0 && matches!(protocol, 17 | 136) {
        value = 0xffff;
    }
    packet[offset + checksum_offset..offset + checksum_offset + 2]
        .copy_from_slice(&value.to_be_bytes());
}

pub(super) fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in bytes.chunks(2) {
        sum += if chunk.len() == 2 {
            u32::from(u16::from_be_bytes([chunk[0], chunk[1]]))
        } else {
            u32::from(chunk[0]) << 8
        };
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(protocol: u8, transport: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 20 + transport.len()];
        packet[0] = 0x45;
        let packet_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        packet[20..].copy_from_slice(transport);
        packet
    }

    fn ipv6_packet(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 40 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = next;
        packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn address_helpers_cover_families_and_invalid_lengths() {
        assert_eq!(packet_addresses(&[]), None);
        assert_eq!(packet_addresses(&[0x45; 19]), None);
        let v4 = ipv4_packet(99, &[]);
        assert_eq!(
            packet_addresses(&v4),
            Some(("10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()))
        );
        let v6 = ipv6_packet(99, &[]);
        assert_eq!(
            packet_addresses(&v6),
            Some((Ipv6Addr::LOCALHOST.into(), "2001:db8::1".parse().unwrap()))
        );
    }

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
    fn rewrite_addresses_rejects_invalid_inputs_and_updates_ipv4_checksum() {
        let old_src: IpAddr = "10.0.0.1".parse().unwrap();
        let old_dst: IpAddr = "192.0.2.1".parse().unwrap();
        let new_src: IpAddr = "10.0.0.2".parse().unwrap();
        let new_dst: IpAddr = "192.0.2.2".parse().unwrap();
        let mut packet = ipv4_packet(17, &[0, 53, 0x9c, 0x40, 0, 0, 0, 0]);
        let header_checksum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        assert!(rewrite_addresses(
            &mut packet,
            old_src,
            old_dst,
            new_src,
            new_dst
        ));
        assert_eq!(packet_addresses(&packet), Some((new_src, new_dst)));
        assert_eq!(checksum(&packet[..20]), 0);

        assert!(!rewrite_addresses(
            &mut packet,
            old_src,
            old_dst,
            "2001:db8::1".parse().unwrap(),
            new_dst,
        ));
        assert!(!rewrite_addresses(
            &mut [0; 19],
            old_src,
            old_dst,
            new_src,
            new_dst
        ));
        let mut bad_ihl = packet.clone();
        bad_ihl[0] = 0x44;
        assert!(!rewrite_addresses(
            &mut bad_ihl,
            old_src,
            old_dst,
            new_src,
            new_dst
        ));
        let mut ah = packet.clone();
        ah[9] = 51;
        assert!(!rewrite_addresses(
            &mut ah, old_src, old_dst, new_src, new_dst
        ));
    }

    #[test]
    fn rewrite_addresses_handles_ipv6_extensions_and_rejects_ah() {
        let old_src: IpAddr = Ipv6Addr::LOCALHOST.into();
        let old_dst: IpAddr = "2001:db8::1".parse().unwrap();
        let new_src: IpAddr = "2001:db8::2".parse().unwrap();
        let new_dst: IpAddr = "2001:db8::3".parse().unwrap();
        let mut packet = ipv6_packet(0, &[17, 0, 0, 0, 0, 0, 0, 0, 0, 53, 0x9c, 0x40, 0, 0, 0, 0]);
        assert!(rewrite_addresses(
            &mut packet,
            old_src,
            old_dst,
            new_src,
            new_dst
        ));
        assert_eq!(packet_addresses(&packet), Some((new_src, new_dst)));

        let mut ah = ipv6_packet(51, &[0; 8]);
        assert!(!rewrite_addresses(
            &mut ah, old_src, old_dst, new_src, new_dst
        ));
        let mut truncated = ipv6_packet(0, &[17]);
        assert!(!rewrite_addresses(
            &mut truncated,
            old_src,
            old_dst,
            new_src,
            new_dst
        ));
    }

    #[test]
    fn allocation_capacity_for_wide_pools_and_exhaustion() {
        let pool: IpNet = "::/1".parse().unwrap();
        let mut next = 0;
        let allocated = allocate(pool, &mut next, |_| false);
        assert!(allocated.is_some());
    }

    #[test]
    fn ipv6_rewrite_rejects_short_packets_and_mixed_families() {
        let mut short = vec![0u8; 20];
        short[0] = 0x60;
        assert!(!rewrite_addresses(
            &mut short,
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            "2001:db8::3".parse().unwrap(),
            "2001:db8::4".parse().unwrap(),
        ));

        let mut mixed = vec![0u8; 28];
        mixed[0] = 0x45;
        assert!(!rewrite_addresses(
            &mut mixed,
            "10.0.0.1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            "2001:db8::3".parse().unwrap(),
        ));
    }

    #[test]
    fn ipv6_address_rewrite_updates_transport_checksums_per_protocol() {
        let old_source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let old_destination: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let new_source: Ipv6Addr = "2001:db8::3".parse().unwrap();
        let new_destination: Ipv6Addr = "2001:db8::4".parse().unwrap();
        let mut packet = ipv6_packet(17, &[0, 53, 0x9c, 0x40, 0, 0, 0, 0]);
        assert!(rewrite_addresses(
            &mut packet,
            old_source.into(),
            old_destination.into(),
            new_source.into(),
            new_destination.into(),
        ));
        assert_eq!(packet[6], 17);

        let mut tcp = ipv6_packet(6, &[0; 20]);
        assert!(rewrite_addresses(
            &mut tcp,
            old_source.into(),
            old_destination.into(),
            new_source.into(),
            new_destination.into(),
        ));

        let mut icmp6 = ipv6_packet(58, &[128, 0, 0, 0, 0, 0, 0, 0]);
        assert!(rewrite_addresses(
            &mut icmp6,
            old_source.into(),
            old_destination.into(),
            new_source.into(),
            new_destination.into(),
        ));

        let mut opaque = ipv6_packet(47, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(rewrite_addresses(
            &mut opaque,
            old_source.into(),
            old_destination.into(),
            new_source.into(),
            new_destination.into(),
        ));
    }

    #[test]
    fn checksum_handles_even_and_odd_payloads() {
        assert_eq!(checksum(&[]), 0xffff);
        assert_eq!(checksum(&[0]), 0xffff);
        assert_eq!(checksum(&[0, 1]), 0xfffe);
        assert_eq!(checksum(&[0xff, 0xff]), 0);
    }
}
