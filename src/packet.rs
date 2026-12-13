//! Pure IP and transport header primitives shared by the packet translators.
//!
//! Nothing here owns state: callers keep their flow tables and locks and rely
//! on these parsers to bound every offset they later write through, so a
//! malformed packet is rejected before any lock-holding rewrite can index it.

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
/// IPsec AH authenticates the fields a translator would rewrite.
pub(crate) const AH: u8 = 51;

/// Orientation of a packet relative to the local endpoint of its flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// Sent by the local endpoint: the packet's source identifier is local.
    Forward,
    /// Sent to the local endpoint: the packet's destination identifier is local.
    Return,
}

/// The transport header of an unfragmented packet or of a first fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Transport {
    pub(crate) protocol: u8,
    pub(crate) offset: usize,
    pub(crate) ipv4: bool,
}

impl Transport {
    /// Locates the transport header.  Malformed IP headers and non-initial
    /// fragments, whose payload carries no transport header, yield `None`.
    pub(crate) fn locate(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => {
                let offset = usize::from(packet[0] & 0x0f) * 4;
                if offset < 20 || packet.len() < offset {
                    return None;
                }
                let fragment_offset = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
                (fragment_offset == 0).then_some(Self {
                    protocol: packet[9],
                    offset,
                    ipv4: true,
                })
            }
            6 => {
                let (offset, protocol) = ipv6_transport(packet)?;
                Some(Self {
                    protocol,
                    offset,
                    ipv4: false,
                })
            }
            _ => None,
        }
    }

    /// Reads the flow identifiers a translator keys on and rewrites.
    ///
    /// TCP/UDP ports and ICMP/ICMPv6 Echo identifiers are rewritable; any
    /// other protocol yields opaque zero identifiers.  `None` means the packet
    /// must not be translated: its TCP/UDP/ICMP header is truncated, it is not
    /// the Echo message expected for `direction` and its IP family, or it is
    /// protected by AH.
    pub(crate) fn ids(self, packet: &[u8], direction: Direction) -> Option<TransportIds> {
        let offset = self.offset;
        let ids = match (self.protocol, self.ipv4) {
            (TCP | UDP, _) => {
                let (header_len, checksum) = if self.protocol == TCP {
                    (20, 16)
                } else {
                    (8, 6)
                };
                let header = packet.get(offset..offset + header_len)?;
                let source = u16::from_be_bytes([header[0], header[1]]);
                let destination = u16::from_be_bytes([header[2], header[3]]);
                let (local, remote, field) = match direction {
                    Direction::Forward => (source, destination, offset),
                    Direction::Return => (destination, source, offset + 2),
                };
                TransportIds {
                    protocol: self.protocol,
                    local,
                    remote,
                    field: Some(IdField {
                        offset: field,
                        checksum: offset + checksum,
                        // An IPv4 UDP checksum of zero means "not computed".
                        optional_checksum: self.protocol == UDP && self.ipv4,
                    }),
                }
            }
            (ICMP, true) | (ICMPV6, false) => {
                let header = packet.get(offset..offset + 8)?;
                let echo = match (self.ipv4, direction) {
                    (true, Direction::Forward) => 8,
                    (true, Direction::Return) => 0,
                    (false, Direction::Forward) => 128,
                    (false, Direction::Return) => 129,
                };
                if header[0] != echo {
                    return None;
                }
                TransportIds {
                    protocol: self.protocol,
                    local: u16::from_be_bytes([header[4], header[5]]),
                    remote: 0,
                    field: Some(IdField {
                        offset: offset + 4,
                        checksum: offset + 2,
                        optional_checksum: false,
                    }),
                }
            }
            (ICMP | ICMPV6 | AH, _) => return None,
            (protocol, _) => TransportIds {
                protocol,
                local: 0,
                remote: 0,
                field: None,
            },
        };
        Some(ids)
    }
}

/// Flow identifiers of one packet, oriented by [`Direction`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct TransportIds {
    pub(crate) protocol: u8,
    pub(crate) local: u16,
    pub(crate) remote: u16,
    field: Option<IdField>,
}

/// Where the local identifier and the checksum covering it live.
#[derive(Clone, Copy, Debug)]
struct IdField {
    offset: usize,
    checksum: usize,
    optional_checksum: bool,
}

impl TransportIds {
    /// Locates the transport header and reads its identifiers; see
    /// [`Transport::locate`] and [`Transport::ids`].
    pub(crate) fn parse(packet: &[u8], direction: Direction) -> Option<Self> {
        Transport::locate(packet)?.ids(packet, direction)
    }

    /// Whether `local` lives in a header field that [`Self::rewrite`] changes.
    pub(crate) fn is_rewritable(&self) -> bool {
        self.field.is_some()
    }

    /// Replaces the local identifier in `packet`, the packet these
    /// identifiers were read from, and updates the transport checksum
    /// incrementally (RFC 1624).  Opaque identifiers are left untouched.
    pub(crate) fn rewrite(&self, packet: &mut [u8], replacement: u16) {
        let Some(field) = self.field else {
            return;
        };
        let read = |packet: &[u8], at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
        let old = read(packet, field.offset);
        let current = read(packet, field.checksum);
        packet[field.offset..field.offset + 2].copy_from_slice(&replacement.to_be_bytes());
        if field.optional_checksum && current == 0 {
            return;
        }
        // HC' = ~(~HC + ~m + m')
        let mut sum = u32::from(!current) + u32::from(!old) + u32::from(replacement);
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        // Both encodings of one's-complement zero are valid; never emit the
        // one an IPv4 UDP receiver would read as "no checksum".
        let updated = match !(sum as u16) {
            0 => 0xffff,
            value => value,
        };
        packet[field.checksum..field.checksum + 2].copy_from_slice(&updated.to_be_bytes());
    }
}

/// Walks the IPv6 extension headers that may precede a transport header,
/// returning its offset and protocol.  Non-initial fragments and chains of
/// more than eight headers yield `None`; the offset may lie past the end of a
/// truncated packet, so callers bound it before reading.
pub(crate) fn ipv6_transport(packet: &[u8]) -> Option<(usize, u8)> {
    if packet.len() < 40 {
        return None;
    }
    let mut next = packet[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let header = packet.get(offset..offset + 2)?;
                next = header[0];
                offset += (usize::from(header[1]) + 1) * 8;
            }
            44 => {
                let header = packet.get(offset..offset + 8)?;
                let fragment = u16::from_be_bytes([header[2], header[3]]);
                if fragment & 0xfff8 != 0 {
                    return None;
                }
                next = header[0];
                offset += 8;
            }
            _ => return Some((offset, next)),
        }
    }
    None
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(protocol: u8, transport: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 20 + transport.len()];
        packet[0] = 0x45;
        packet[9] = protocol;
        packet[20..].copy_from_slice(transport);
        packet
    }

    fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 40 + payload.len()];
        packet[0] = 0x60;
        packet[6] = next;
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn read(packet: &[u8], at: usize) -> u16 {
        u16::from_be_bytes([packet[at], packet[at + 1]])
    }

    /// Full RFC 1071 sum over the transport header, without a pseudo-header.
    fn sum(bytes: &[u8]) -> u16 {
        let mut sum = bytes
            .chunks(2)
            .map(|word| u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)])))
            .sum::<u32>();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn ports_and_echo_identifiers_are_oriented_by_direction() {
        let mut tcp = [0u8; 20];
        tcp[..4].copy_from_slice(&[0x9c, 0x40, 0x01, 0xbb]);
        let tcp = ipv4(TCP, &tcp);
        let forward = TransportIds::parse(&tcp, Direction::Forward).unwrap();
        assert_eq!(
            (forward.protocol, forward.local, forward.remote),
            (6, 40_000, 443)
        );
        let reply = TransportIds::parse(&tcp, Direction::Return).unwrap();
        assert_eq!((reply.local, reply.remote), (443, 40_000));

        let echo = ipv4(ICMP, &[8, 0, 0, 0, 0x12, 0x34, 0, 0]);
        assert_eq!(
            TransportIds::parse(&echo, Direction::Forward)
                .unwrap()
                .local,
            0x1234
        );
        assert!(TransportIds::parse(&echo, Direction::Return).is_none());
        let echo6 = ipv6(ICMPV6, &[129, 0, 0, 0, 0x12, 0x34, 0, 0]);
        let reply = TransportIds::parse(&echo6, Direction::Return).unwrap();
        assert_eq!((reply.local, reply.remote), (0x1234, 0));
        assert!(TransportIds::parse(&echo6, Direction::Forward).is_none());

        let opaque = TransportIds::parse(&ipv4(47, &[1, 2, 3]), Direction::Forward).unwrap();
        assert_eq!((opaque.protocol, opaque.local, opaque.remote), (47, 0, 0));
        assert!(!opaque.is_rewritable());
    }

    #[test]
    fn truncated_mismatched_and_authenticated_transports_are_refused() {
        for (protocol, header_len) in [(TCP, 20), (UDP, 8), (ICMP, 8)] {
            let mut header = vec![0; header_len];
            header[0] = 8;
            let packet = ipv4(protocol, &header);
            assert!(TransportIds::parse(&packet, Direction::Forward).is_some());
            // The first four bytes alone used to pass the TCP/UDP bound.
            for len in [24, 20 + header_len - 1] {
                assert!(TransportIds::parse(&packet[..len], Direction::Forward).is_none());
            }
        }
        // ICMP Echo is only meaningful in its own IP family.
        assert!(
            TransportIds::parse(&ipv6(ICMP, &[128, 0, 0, 0, 0, 1, 0, 0]), Direction::Forward)
                .is_none()
        );
        assert!(
            TransportIds::parse(
                &ipv4(ICMPV6, &[128, 0, 0, 0, 0, 1, 0, 0]),
                Direction::Forward
            )
            .is_none()
        );
        assert!(TransportIds::parse(&ipv4(AH, &[0; 12]), Direction::Forward).is_none());
        assert!(TransportIds::parse(&ipv6(AH, &[0; 12]), Direction::Return).is_none());
    }

    #[test]
    fn malformed_ip_headers_and_non_initial_fragments_have_no_transport() {
        assert_eq!(Transport::locate(&[]), None);
        assert_eq!(Transport::locate(&[0x45; 19]), None);
        let mut short_ihl = ipv4(UDP, &[0; 8]);
        short_ihl[0] = 0x44;
        assert_eq!(Transport::locate(&short_ihl), None);
        let mut long_ihl = ipv4(UDP, &[0; 8]);
        long_ihl[0] = 0x4f;
        assert_eq!(Transport::locate(&long_ihl), None);

        // A first fragment (MF set, offset zero) still carries the header.
        let mut fragment = ipv4(UDP, &[0; 8]);
        fragment[6] = 0x20;
        assert!(Transport::locate(&fragment).is_some());
        fragment[6..8].copy_from_slice(&1_u16.to_be_bytes());
        assert_eq!(Transport::locate(&fragment), None);

        assert_eq!(Transport::locate(&[0x60; 39]), None);
        assert_eq!(ipv6_transport(&[0x60; 7]), None);
    }

    #[test]
    fn ipv6_walk_skips_extensions_and_refuses_later_fragments() {
        let extension = ipv6(
            0,
            &[UDP, 0, 0, 0, 0, 0, 0, 0, 0, 53, 0x9c, 0x40, 0, 0, 0, 0],
        );
        assert_eq!(ipv6_transport(&extension), Some((48, UDP)));
        assert_eq!(
            TransportIds::parse(&extension, Direction::Forward)
                .unwrap()
                .local,
            53
        );
        let mut overrun = extension.clone();
        overrun[41] = 0xff;
        assert_eq!(ipv6_transport(&overrun), Some((40 + 256 * 8, UDP)));
        assert!(TransportIds::parse(&overrun, Direction::Forward).is_none());

        let mut fragment = ipv6(
            44,
            &[UDP, 0, 0, 0, 0, 0, 0, 0, 0, 53, 0x9c, 0x40, 0, 0, 0, 0],
        );
        assert_eq!(ipv6_transport(&fragment), Some((48, UDP)));
        fragment[42..44].copy_from_slice(&8_u16.to_be_bytes());
        assert_eq!(ipv6_transport(&fragment), None);

        assert_eq!(ipv6_transport(&ipv6(0, &[0; 8 * 8])), None);
        assert_eq!(ipv6_transport(&ipv6(0, &[UDP])), None);
    }

    #[test]
    fn rewrite_updates_the_checksum_incrementally() {
        let mut tcp = [0u8; 20];
        tcp[..4].copy_from_slice(&[0x9c, 0x40, 0x01, 0xbb]);
        tcp[4..8].copy_from_slice(&[1, 2, 3, 4]);
        let checksum = sum(&tcp);
        tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
        let mut packet = ipv4(TCP, &tcp);
        for direction in [Direction::Forward, Direction::Return] {
            TransportIds::parse(&packet, direction)
                .unwrap()
                .rewrite(&mut packet, 1234);
            assert_eq!(sum(&packet[20..]), 0, "checksum must stay valid");
        }
        assert_eq!((read(&packet, 20), read(&packet, 22)), (1234, 1234));

        let mut echo = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        let checksum = sum(&echo);
        echo[2..4].copy_from_slice(&checksum.to_be_bytes());
        let mut packet = ipv4(ICMP, &echo);
        TransportIds::parse(&packet, Direction::Forward)
            .unwrap()
            .rewrite(&mut packet, 77);
        assert_eq!(read(&packet, 24), 77);
        assert_eq!(sum(&packet[20..]), 0);
    }

    #[test]
    fn rewrite_preserves_absent_udp_checksums_and_never_emits_zero() {
        let mut ipv4_udp = ipv4(UDP, &[0x9c, 0x40, 0, 53, 0, 8, 0, 0]);
        TransportIds::parse(&ipv4_udp, Direction::Forward)
            .unwrap()
            .rewrite(&mut ipv4_udp, 1234);
        assert_eq!((read(&ipv4_udp, 20), read(&ipv4_udp, 26)), (1234, 0));

        // IPv6 UDP checksums are mandatory; old = 0xffff, replacement =
        // 0xffff and a zero checksum fold to zero, which is sent as 0xffff.
        let mut ipv6_udp = ipv6(UDP, &[0xff, 0xff, 0, 53, 0, 8, 0, 0]);
        TransportIds::parse(&ipv6_udp, Direction::Forward)
            .unwrap()
            .rewrite(&mut ipv6_udp, 0xffff);
        assert_eq!(read(&ipv6_udp, 46), 0xffff);

        let mut opaque = ipv4(47, &[1, 2, 3, 4]);
        let unchanged = opaque.clone();
        TransportIds::parse(&opaque, Direction::Forward)
            .unwrap()
            .rewrite(&mut opaque, 9);
        assert_eq!(opaque, unchanged);
    }
}
