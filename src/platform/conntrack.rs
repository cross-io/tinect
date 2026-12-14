//! Conntrack cleanup used by direct fallback reinjection.
//!
//! A packet routed into TUN has already created a zone-zero conntrack entry.
//! Before reinjecting that packet in a dedicated directional zone, remove the
//! first-pass entry with an ID-guarded ctnetlink delete.  The ID guard prevents
//! a delayed request from deleting a newer flow that reused the same tuple.
//!
//! Packet parsing is shared; the backend owns the conntrack worker.

use super::{PlatformError, imp};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) const IPPROTO_TCP: u8 = 6;
pub(super) const IPPROTO_UDP: u8 = 17;
pub(super) const IPPROTO_DCCP: u8 = 33;
pub(super) const IPPROTO_SCTP: u8 = 132;
pub(super) const IPPROTO_ICMP: u8 = 1;
pub(super) const IPPROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConntrackFlowKey(ConntrackTuple);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct ConntrackTuple {
    pub(super) source: IpAddr,
    pub(super) destination: IpAddr,
    pub(super) protocol: u8,
    pub(super) transport: TransportTuple,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum TransportTuple {
    Ports { source: u16, destination: u16 },
    Icmp { id: u16, kind: u8, code: u8 },
    None,
}

impl ConntrackTuple {
    pub(super) fn parse(packet: &[u8]) -> Option<Self> {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => Self::parse_ipv4(packet),
            Some(6) => Self::parse_ipv6(packet),
            _ => None,
        }
    }

    fn parse_ipv4(packet: &[u8]) -> Option<Self> {
        if packet.len() < 20 {
            return None;
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if header_len < 20 || packet.len() < header_len {
            return None;
        }
        // Conntrack defragmentation normally makes the TUN packet whole.  Do
        // not guess a tuple if a platform configuration exposes fragments.
        if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
            return None;
        }
        let protocol = packet[9];
        let source = IpAddr::V4(Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        ));
        let destination = IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ));
        Some(Self {
            source,
            destination,
            protocol,
            transport: parse_transport(packet, header_len, protocol, false)?,
        })
    }

    fn parse_ipv6(packet: &[u8]) -> Option<Self> {
        if packet.len() < 40 {
            return None;
        }
        let source = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?));
        let destination = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?));
        let mut protocol = packet[6];
        let mut offset = 40_usize;
        for _ in 0..8 {
            match protocol {
                // Hop-by-Hop, Routing, and Destination Options.
                0 | 43 | 60 => {
                    let header = packet.get(offset..offset + 2)?;
                    protocol = header[0];
                    offset = offset.checked_add((usize::from(header[1]) + 1) * 8)?;
                    if offset > packet.len() {
                        return None;
                    }
                }
                // Fragment Header.  See the IPv4 comment above.
                44 => return None,
                // Authentication Header length is in 32-bit words minus two.
                51 => {
                    let header = packet.get(offset..offset + 2)?;
                    protocol = header[0];
                    offset = offset.checked_add((usize::from(header[1]) + 2) * 4)?;
                    if offset > packet.len() {
                        return None;
                    }
                }
                _ => break,
            }
        }
        Some(Self {
            source,
            destination,
            protocol,
            transport: parse_transport(packet, offset, protocol, true)?,
        })
    }
}

fn parse_transport(
    packet: &[u8],
    offset: usize,
    protocol: u8,
    ipv6: bool,
) -> Option<TransportTuple> {
    match protocol {
        IPPROTO_TCP | IPPROTO_UDP | IPPROTO_DCCP | IPPROTO_SCTP => {
            let header = packet.get(offset..offset + 4)?;
            Some(TransportTuple::Ports {
                source: u16::from_be_bytes([header[0], header[1]]),
                destination: u16::from_be_bytes([header[2], header[3]]),
            })
        }
        protocol if (protocol == IPPROTO_ICMP && !ipv6) || (protocol == IPPROTO_ICMPV6 && ipv6) => {
            let header = packet.get(offset..offset + 8)?;
            Some(TransportTuple::Icmp {
                id: u16::from_be_bytes([header[4], header[5]]),
                kind: header[0],
                code: header[1],
            })
        }
        _ => Some(TransportTuple::None),
    }
}

/// A bounded, single-socket conntrack worker for direct fallback.
#[derive(Clone)]
pub struct DirectConntrack {
    pub(super) zone: u16,
    pub(super) worker: imp::ConntrackWorker,
}

impl DirectConntrack {
    pub fn open(zone: u16) -> Result<Self, PlatformError> {
        if zone == 0 {
            return Err(PlatformError::Command(
                "direct fallback conntrack zone must be non-zero".into(),
            ));
        }
        Ok(Self {
            zone,
            worker: imp::ConntrackWorker::start(zone)?,
        })
    }

    pub fn flow_key(&self, packet: &[u8]) -> Option<ConntrackFlowKey> {
        ConntrackTuple::parse(packet).map(ConntrackFlowKey)
    }

    pub async fn delete_default(&self, packet: &[u8]) -> Result<ConntrackFlowKey, PlatformError> {
        let key = self.flow_key(packet).ok_or_else(|| {
            PlatformError::Command("packet has no deletable conntrack tuple".into())
        })?;
        self.delete(key.clone(), 0).await?;
        Ok(key)
    }

    pub async fn delete_fallback(&self, key: ConntrackFlowKey) -> Result<(), PlatformError> {
        self.delete(key, self.zone).await
    }

    async fn delete(&self, key: ConntrackFlowKey, zone: u16) -> Result<(), PlatformError> {
        self.worker.delete(key.0, zone).await
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::platform) fn ipv4_udp_packet() -> Vec<u8> {
        let mut packet = vec![0_u8; 28];
        packet[0] = 0x45;
        packet[9] = IPPROTO_UDP;
        packet[12..16].copy_from_slice(&[10, 64, 0, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 7]);
        packet[20..22].copy_from_slice(&40000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443_u16.to_be_bytes());
        packet
    }

    fn ipv4_packet(protocol: u8, transport: &[u8]) -> Vec<u8> {
        let mut packet = vec![0_u8; 20 + transport.len()];
        packet[0] = 0x45;
        let packet_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 64, 0, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 7]);
        packet[20..].copy_from_slice(transport);
        packet
    }

    fn ipv6_packet(next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0_u8; 40 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = next_header;
        packet[8..24].copy_from_slice(&"fd00:64::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn parses_ipv4_udp_conntrack_tuple() {
        assert_eq!(
            ConntrackTuple::parse(&ipv4_udp_packet()),
            Some(ConntrackTuple {
                source: "10.64.0.1".parse().unwrap(),
                destination: "198.51.100.7".parse().unwrap(),
                protocol: IPPROTO_UDP,
                transport: TransportTuple::Ports {
                    source: 40000,
                    destination: 443,
                },
            })
        );
    }

    #[test]
    fn parses_ipv6_extensions_and_icmp_tuple() {
        let mut packet = vec![0_u8; 56];
        packet[0] = 0x60;
        packet[6] = 60;
        packet[8..24].copy_from_slice(&"fd00:64::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        packet[40] = IPPROTO_ICMPV6;
        packet[41] = 0;
        packet[48] = 128;
        packet[52..54].copy_from_slice(&1234_u16.to_be_bytes());
        assert_eq!(
            ConntrackTuple::parse(&packet).unwrap().transport,
            TransportTuple::Icmp {
                id: 1234,
                kind: 128,
                code: 0,
            }
        );
    }

    #[test]
    fn rejects_fragments_and_truncated_transport_headers() {
        let mut fragment = ipv4_udp_packet();
        fragment[6..8].copy_from_slice(&1_u16.to_be_bytes());
        assert!(ConntrackTuple::parse(&fragment).is_none());
        assert!(ConntrackTuple::parse(&ipv4_udp_packet()[..22]).is_none());
    }

    #[test]
    fn parses_all_port_protocols_and_unknown_payloads() {
        let transport = [0x9c, 0x40, 0x01, 0xbb];
        for protocol in [IPPROTO_TCP, IPPROTO_UDP, IPPROTO_DCCP, IPPROTO_SCTP] {
            assert_eq!(
                ConntrackTuple::parse(&ipv4_packet(protocol, &transport))
                    .unwrap()
                    .transport,
                TransportTuple::Ports {
                    source: 40_000,
                    destination: 443,
                }
            );
        }
        assert_eq!(
            ConntrackTuple::parse(&ipv4_packet(47, &[1, 2, 3]))
                .unwrap()
                .transport,
            TransportTuple::None
        );
    }

    #[test]
    fn parses_complete_ipv4_options_before_the_transport_header() {
        let mut packet = vec![0_u8; 32];
        packet[0] = 0x46;
        let packet_len = packet.len() as u16;
        packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
        packet[9] = IPPROTO_UDP;
        packet[12..16].copy_from_slice(&[10, 64, 0, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 7]);
        packet[24..26].copy_from_slice(&40_000_u16.to_be_bytes());
        packet[26..28].copy_from_slice(&443_u16.to_be_bytes());

        assert_eq!(
            ConntrackTuple::parse(&packet).unwrap().transport,
            TransportTuple::Ports {
                source: 40_000,
                destination: 443,
            }
        );
    }

    #[test]
    fn parses_icmpv4_and_rejects_wrong_family_icmpv6() {
        let mut icmp = ipv4_packet(IPPROTO_ICMP, &[8, 0, 0, 0, 0x12, 0x34, 0, 0]);
        assert_eq!(
            ConntrackTuple::parse(&icmp).unwrap().transport,
            TransportTuple::Icmp {
                id: 0x1234,
                kind: 8,
                code: 0,
            }
        );
        icmp[9] = IPPROTO_ICMPV6;
        assert_eq!(
            ConntrackTuple::parse(&icmp).unwrap().transport,
            TransportTuple::None
        );
    }

    #[test]
    fn rejects_malformed_ipv4_and_ipv6_headers() {
        assert!(ConntrackTuple::parse(&[]).is_none());
        assert!(ConntrackTuple::parse(&[0x45; 19]).is_none());

        let mut invalid_ihl = ipv4_udp_packet();
        invalid_ihl[0] = 0x44;
        assert!(ConntrackTuple::parse(&invalid_ihl).is_none());

        let mut options = ipv4_packet(IPPROTO_UDP, &[0; 8]);
        options[0] = 0x46;
        options.truncate(24);
        options[2..4].copy_from_slice(&24_u16.to_be_bytes());
        assert!(ConntrackTuple::parse(&options).is_none());

        let mut extension = ipv6_packet(0, &[17, 1, 0, 0]);
        assert!(ConntrackTuple::parse(&extension).is_none());
        extension = ipv6_packet(44, &[0; 8]);
        assert!(ConntrackTuple::parse(&extension).is_none());
    }

    #[test]
    fn parses_ipv6_routing_and_authentication_headers() {
        // Routing header (43): one 8-byte segment, then an ICMPv6 echo request.
        let routing = ipv6_packet(
            43,
            &[
                IPPROTO_ICMPV6,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                128,
                0,
                0,
                0,
                0x04,
                0xd2,
                0,
                0,
            ],
        );
        assert_eq!(
            ConntrackTuple::parse(&routing).unwrap().transport,
            TransportTuple::Icmp {
                id: 1234,
                kind: 128,
                code: 0,
            }
        );

        // AH (51): payload length 0 means an 8-byte header.
        let auth = ipv6_packet(
            51,
            &[
                IPPROTO_ICMPV6,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                128,
                0,
                0,
                0,
                0x04,
                0xd2,
                0,
                0,
            ],
        );
        assert_eq!(
            ConntrackTuple::parse(&auth).unwrap().transport,
            TransportTuple::Icmp {
                id: 1234,
                kind: 128,
                code: 0,
            }
        );
    }

    #[test]
    fn rejects_ipv6_authentication_header_past_end_of_packet() {
        // AH payload length 255 would place the transport header far past the
        // end of the packet.
        let packet = ipv6_packet(51, &[IPPROTO_ICMPV6, 0xff, 0, 0, 0, 0, 0, 0]);
        assert!(ConntrackTuple::parse(&packet).is_none());
    }

    #[test]
    fn direct_conntrack_rejects_zero_zone() {
        let error = DirectConntrack::open(0)
            .err()
            .expect("zero zone is rejected");
        assert!(error.to_string().contains("must be non-zero"));
    }

    #[test]
    fn rejects_truncated_ipv6_extension_headers() {
        // One byte of a Hop-by-Hop or Authentication header remains: the
        // two-byte header read fails before any length arithmetic.
        assert!(ConntrackTuple::parse(&ipv6_packet(0, &[IPPROTO_UDP])).is_none());
        assert!(ConntrackTuple::parse(&ipv6_packet(51, &[IPPROTO_UDP])).is_none());
    }

    #[test]
    fn rejects_truncated_icmp_transport_headers() {
        assert!(
            ConntrackTuple::parse(&ipv4_packet(IPPROTO_ICMP, &[8, 0, 0, 0, 0x12, 0x34, 0]))
                .is_none()
        );
        assert!(
            ConntrackTuple::parse(&ipv6_packet(IPPROTO_ICMPV6, &[128, 0, 0, 0, 0x04, 0xd2, 0]))
                .is_none()
        );
    }

    #[test]
    fn rejects_short_ipv6_and_unknown_version_packets() {
        assert!(ConntrackTuple::parse(&[0x60; 39]).is_none());
        assert!(ConntrackTuple::parse(&[0x55; 20]).is_none());
    }

    #[test]
    fn parses_up_to_eight_chained_ipv6_extension_headers() {
        // Eight Hop-by-Hop headers, the last pointing at UDP.
        let mut payload = Vec::new();
        for index in 0..8 {
            let next = if index == 7 { IPPROTO_UDP } else { 0 };
            payload.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
        }
        payload.extend_from_slice(&40000_u16.to_be_bytes());
        payload.extend_from_slice(&443_u16.to_be_bytes());
        payload.extend_from_slice(&[0; 4]);
        assert_eq!(
            ConntrackTuple::parse(&ipv6_packet(0, &payload))
                .unwrap()
                .transport,
            TransportTuple::Ports {
                source: 40000,
                destination: 443,
            }
        );

        // A ninth chained header exceeds the extension walk bound; the tuple
        // is still returned with an opaque transport.
        let mut payload = vec![0_u8; 9 * 8];
        payload.extend_from_slice(&40000_u16.to_be_bytes());
        payload.extend_from_slice(&443_u16.to_be_bytes());
        assert_eq!(
            ConntrackTuple::parse(&ipv6_packet(0, &payload))
                .unwrap()
                .transport,
            TransportTuple::None
        );
    }
}
