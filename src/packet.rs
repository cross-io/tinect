//! Pure IP and transport header primitives shared by the dataplane, the
//! packet translators, and conntrack.
//!
//! Nothing here owns state: callers keep their flow tables and locks and rely
//! on [`IpView`] to bound every offset they later write through, so a
//! malformed packet is rejected before any lock-holding rewrite can index it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const ICMP: u8 = 1;
pub(crate) const TCP: u8 = 6;
pub(crate) const UDP: u8 = 17;
const DCCP: u8 = 33;
/// IPsec AH authenticates the fields a translator would rewrite.
pub(crate) const AH: u8 = 51;
pub(crate) const ICMPV6: u8 = 58;
const UDP_LITE: u8 = 136;

// IPv6 extension headers (RFC 8200 section 4) other than AH.
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const DESTINATION_OPTIONS: u8 = 60;
/// IPv6 extension headers walked before the header after them is taken as
/// the transport, whatever it is.
const MAX_EXTENSION_HEADERS: usize = 8;

/// RFC 1071 Internet checksum arithmetic.
pub(crate) mod checksum {
    /// A one's-complement sum of big-endian 16-bit words.
    #[derive(Clone, Copy, Default)]
    struct Sum(u64);

    impl Sum {
        /// Adds `bytes` as words, padding an odd final byte with zero.
        fn add(mut self, bytes: &[u8]) -> Self {
            let (words, rest) = bytes.as_chunks::<2>();
            for word in words {
                self.0 += u64::from(u16::from_be_bytes(*word));
            }
            if let [last] = rest {
                self.0 += u64::from(*last) << 8;
            }
            self
        }

        /// The checksum field value: the complement of the folded sum.
        fn finish(self) -> u16 {
            let mut sum = self.0;
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        }
    }

    /// The checksum of `bytes` alone, such as an IPv4 header or an ICMP
    /// message.
    pub(crate) fn of(bytes: &[u8]) -> u16 {
        Sum::default().add(bytes).finish()
    }

    /// The checksum of the transport segment from `offset` to the end of
    /// `packet`, including the pseudo-header (RFC 793 section 3.1, RFC 8200
    /// section 8.1) of the IPv4 or IPv6 header that precedes it.  `packet`
    /// must start with a header [`super::IpView`] accepts, and the segment's
    /// checksum field must be zero.
    pub(crate) fn transport(packet: &[u8], offset: usize, protocol: u8) -> u16 {
        // Source and destination are contiguous in both header formats.
        let addresses = if packet[0] >> 4 == 4 {
            &packet[12..20]
        } else {
            &packet[8..40]
        };
        let segment = &packet[offset..];
        Sum(u64::from(protocol) + segment.len() as u64)
            .add(addresses)
            .add(segment)
            .finish()
    }

    /// Updates `checksum` for the words of `old` replaced by those of `new`
    /// (RFC 1624 eqn. 3: `HC' = ~(~HC + ~m + m')`).  Callers choose which of
    /// the two encodings of zero a result of zero is sent as.
    pub(crate) fn update(checksum: u16, old: &[u8], new: &[u8]) -> u16 {
        debug_assert_eq!(old.len(), new.len());
        let (old, _) = old.as_chunks::<2>();
        let mut sum = Sum(u64::from(!checksum)).add(new);
        for word in old {
            sum.0 += u64::from(!u16::from_be_bytes(*word));
        }
        sum.finish()
    }
}

/// One parse of an IPv4 or IPv6 header and of the transport header it leads
/// to, including the single IPv6 extension-header walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IpView {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    /// `None` when the packet carries no locatable transport header: a
    /// non-initial fragment, or an IPv6 extension header that is truncated
    /// or extends past the end of the packet.
    pub(crate) transport: Option<Transport>,
}

/// Where a transport header starts.  `offset` never exceeds the packet
/// length, but the transport header itself may still be truncated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Transport {
    /// The IP protocol after at most eight IPv6 extension headers; an
    /// extension header number here means the chain is longer than that.
    pub(crate) protocol: u8,
    pub(crate) offset: usize,
    pub(crate) ipv4: bool,
    /// The first fragment of a fragmented datagram: IPv4 More Fragments, or
    /// an IPv6 Fragment header at offset zero.
    pub(crate) fragment: bool,
    /// An IPv6 Authentication Header was walked.  An IPv4 AH is `protocol`
    /// itself.
    pub(crate) authenticated: bool,
}

impl IpView {
    /// Parses a complete IPv4 header (as long as its IHL claims, at least 20
    /// bytes) or the 40-byte IPv6 fixed header; anything else yields `None`.
    pub(crate) fn parse(packet: &[u8]) -> Option<Self> {
        match packet.first()? >> 4 {
            4 => {
                let header_len = usize::from(packet[0] & 0x0f) * 4;
                if header_len < 20 || packet.len() < header_len {
                    return None;
                }
                let fragment = u16::from_be_bytes([packet[6], packet[7]]);
                Some(Self {
                    source: Ipv4Addr::from(array::<4>(&packet[12..16])).into(),
                    destination: Ipv4Addr::from(array::<4>(&packet[16..20])).into(),
                    transport: (fragment & 0x1fff == 0).then_some(Transport {
                        protocol: packet[9],
                        offset: header_len,
                        ipv4: true,
                        fragment: fragment & 0x2000 != 0,
                        authenticated: false,
                    }),
                })
            }
            6 if packet.len() >= 40 => Some(Self {
                source: Ipv6Addr::from(array::<16>(&packet[8..24])).into(),
                destination: Ipv6Addr::from(array::<16>(&packet[24..40])).into(),
                transport: ipv6_transport(packet),
            }),
            _ => None,
        }
    }

    /// The transport header of an unfragmented datagram.
    pub(crate) fn unfragmented(&self) -> Option<Transport> {
        self.transport.filter(|transport| !transport.fragment)
    }

    /// Replaces both addresses of `packet`, the packet this view was parsed
    /// from, with ones of the same family.  The IPv4 header checksum is
    /// recomputed and a transport checksum covering the pseudo-header is
    /// updated incrementally (RFC 1624).  Packets without a transport header
    /// or protected by AH are left untouched and refused.
    pub(crate) fn rewrite_addresses(
        &self,
        packet: &mut [u8],
        source: IpAddr,
        destination: IpAddr,
    ) -> bool {
        let Some(transport) = self
            .transport
            .filter(|transport| transport.protocol != AH && !transport.authenticated)
        else {
            return false;
        };
        let mut new = [0_u8; 32];
        let addresses = match (source, destination) {
            (IpAddr::V4(source), IpAddr::V4(destination)) if transport.ipv4 => {
                new[..4].copy_from_slice(&source.octets());
                new[4..8].copy_from_slice(&destination.octets());
                12..20
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) if !transport.ipv4 => {
                new[..16].copy_from_slice(&source.octets());
                new[16..].copy_from_slice(&destination.octets());
                8..40
            }
            _ => return false,
        };
        let new = &new[..addresses.len()];
        if let Some(at) = transport.pseudo_header_checksum()
            && let Some(field) = packet.get(at..at + 2)
        {
            let current = u16::from_be_bytes([field[0], field[1]]);
            // An IPv4 UDP checksum of zero means "not computed".
            if !(transport.protocol == UDP && transport.ipv4 && current == 0) {
                let updated = match checksum::update(current, &packet[addresses.clone()], new) {
                    0 if matches!(transport.protocol, UDP | UDP_LITE) => 0xffff,
                    value => value,
                };
                packet[at..at + 2].copy_from_slice(&updated.to_be_bytes());
            }
        }
        packet[addresses].copy_from_slice(new);
        if transport.ipv4 {
            packet[10..12].fill(0);
            let header = checksum::of(&packet[..transport.offset]);
            packet[10..12].copy_from_slice(&header.to_be_bytes());
        }
        true
    }
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes
        .try_into()
        .expect("bounded by the header length check")
}

/// Walks at most [`MAX_EXTENSION_HEADERS`] IPv6 extension headers, AH
/// included.  Non-initial fragments and headers that do not fit in the
/// packet yield `None`.
fn ipv6_transport(packet: &[u8]) -> Option<Transport> {
    let mut transport = Transport {
        protocol: packet[6],
        offset: 40,
        ipv4: false,
        fragment: false,
        authenticated: false,
    };
    for _ in 0..MAX_EXTENSION_HEADERS {
        let offset = transport.offset;
        let (next, length) = match transport.protocol {
            HOP_BY_HOP | ROUTING | DESTINATION_OPTIONS => {
                let header = packet.get(offset..offset + 2)?;
                (header[0], (usize::from(header[1]) + 1) * 8)
            }
            AH => {
                // AH counts its length in 32-bit words, minus two.
                let header = packet.get(offset..offset + 2)?;
                transport.authenticated = true;
                (header[0], (usize::from(header[1]) + 2) * 4)
            }
            FRAGMENT => {
                let header = packet.get(offset..offset + 8)?;
                if u16::from_be_bytes([header[2], header[3]]) & 0xfff8 != 0 {
                    return None;
                }
                transport.fragment = true;
                (header[0], 8)
            }
            _ => break,
        };
        transport.protocol = next;
        transport.offset += length;
    }
    (transport.offset <= packet.len()).then_some(transport)
}

/// Orientation of a packet relative to the local endpoint of its flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    /// Sent by the local endpoint: the packet's source identifier is local.
    Forward,
    /// Sent to the local endpoint: the packet's destination identifier is local.
    Return,
}

impl Transport {
    /// Reads the flow identifiers a translator keys on and rewrites.
    ///
    /// TCP/UDP ports and ICMP/ICMPv6 Echo identifiers are rewritable; any
    /// other protocol yields opaque zero identifiers.  `None` means the packet
    /// must not be translated: its TCP/UDP/ICMP header is truncated, it is not
    /// the Echo message expected for `direction` and its IP family, it is
    /// protected by AH, or its IPv6 extension chain is longer than the walk.
    pub(crate) fn ids(self, packet: &[u8], direction: Direction) -> Option<TransportIds> {
        if self.authenticated {
            return None;
        }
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
            (ICMP | ICMPV6 | AH, _)
            | (HOP_BY_HOP | ROUTING | FRAGMENT | DESTINATION_OPTIONS, false) => return None,
            (protocol, _) => TransportIds {
                protocol,
                local: 0,
                remote: 0,
                field: None,
            },
        };
        Some(ids)
    }

    /// Where a transport checksum covering the IP pseudo-header lives.
    fn pseudo_header_checksum(self) -> Option<usize> {
        let field = match self.protocol {
            TCP => 16,
            UDP | UDP_LITE | DCCP => 6,
            ICMPV6 => 2,
            _ => return None,
        };
        Some(self.offset + field)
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
        // Both encodings of one's-complement zero are valid; never emit the
        // one an IPv4 UDP receiver would read as "no checksum".
        let updated =
            match checksum::update(current, &old.to_be_bytes(), &replacement.to_be_bytes()) {
                0 => 0xffff,
                value => value,
            };
        packet[field.checksum..field.checksum + 2].copy_from_slice(&updated.to_be_bytes());
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4(protocol: u8, transport: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 20 + transport.len()];
        packet[0] = 0x45;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
        packet[20..].copy_from_slice(transport);
        packet
    }

    fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 40 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = next;
        packet[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn read(packet: &[u8], at: usize) -> u16 {
        u16::from_be_bytes([packet[at], packet[at + 1]])
    }

    fn transport(packet: &[u8]) -> Option<Transport> {
        IpView::parse(packet)?.transport
    }

    fn ids(packet: &[u8], direction: Direction) -> Option<TransportIds> {
        transport(packet)?.ids(packet, direction)
    }

    /// Full RFC 1071 sum, written out independently of [`checksum`].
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

    /// A transport segment's sum with its IPv6 pseudo-header spelled out.
    fn ipv6_pseudo_header_sum(packet: &[u8], protocol: u8) -> u16 {
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&((packet.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, protocol]);
        pseudo.extend_from_slice(&packet[40..]);
        sum(&pseudo)
    }

    #[test]
    fn checksums_handle_even_and_odd_payloads_and_pseudo_headers() {
        assert_eq!(checksum::of(&[]), 0xffff);
        assert_eq!(checksum::of(&[0]), 0xffff);
        assert_eq!(checksum::of(&[0, 1]), 0xfffe);
        assert_eq!(checksum::of(&[0xff, 0xff]), 0);
        assert_eq!(checksum::of(&[0x12, 0x34, 0x56]), sum(&[0x12, 0x34, 0x56]));

        let mut udp = ipv6(UDP, &[0x9c, 0x40, 0, 53, 0, 9, 0, 0, 7]);
        let checksum = checksum::transport(&udp, 40, UDP);
        assert_eq!(checksum, ipv6_pseudo_header_sum(&udp, UDP));
        udp[46..48].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(ipv6_pseudo_header_sum(&udp, UDP), 0);

        let mut tcp = ipv4(TCP, &[0x11; 20]);
        tcp[36..38].fill(0);
        let checksum = checksum::transport(&tcp, 20, TCP);
        tcp[36..38].copy_from_slice(&checksum.to_be_bytes());
        let mut pseudo = tcp[12..20].to_vec();
        pseudo.extend_from_slice(&[0, TCP, 0, 20]);
        pseudo.extend_from_slice(&tcp[20..]);
        assert_eq!(sum(&pseudo), 0);
    }

    #[test]
    fn incremental_update_matches_a_full_recomputation() {
        let mut bytes = [0x12, 0x34, 0xab, 0xcd, 0x00, 0x01, 0xff, 0xfe];
        let before = checksum::of(&bytes);
        bytes[2..6].copy_from_slice(&[0x40, 0x00, 0x80, 0x01]);
        let updated =
            checksum::update(before, &[0xab, 0xcd, 0x00, 0x01], &[0x40, 0x00, 0x80, 0x01]);
        assert_eq!(updated, checksum::of(&bytes));
        // The raw result keeps a zero; callers pick its encoding.
        assert_eq!(checksum::update(0xffff, &[0, 0], &[0, 0]), 0);
    }

    #[test]
    fn ports_and_echo_identifiers_are_oriented_by_direction() {
        let mut tcp = [0u8; 20];
        tcp[..4].copy_from_slice(&[0x9c, 0x40, 0x01, 0xbb]);
        let tcp = ipv4(TCP, &tcp);
        let forward = ids(&tcp, Direction::Forward).unwrap();
        assert_eq!(
            (forward.protocol, forward.local, forward.remote),
            (6, 40_000, 443)
        );
        let reply = ids(&tcp, Direction::Return).unwrap();
        assert_eq!((reply.local, reply.remote), (443, 40_000));

        let echo = ipv4(ICMP, &[8, 0, 0, 0, 0x12, 0x34, 0, 0]);
        assert_eq!(ids(&echo, Direction::Forward).unwrap().local, 0x1234);
        assert!(ids(&echo, Direction::Return).is_none());
        let echo6 = ipv6(ICMPV6, &[129, 0, 0, 0, 0x12, 0x34, 0, 0]);
        let reply = ids(&echo6, Direction::Return).unwrap();
        assert_eq!((reply.local, reply.remote), (0x1234, 0));
        assert!(ids(&echo6, Direction::Forward).is_none());

        let opaque = ids(&ipv4(47, &[1, 2, 3]), Direction::Forward).unwrap();
        assert_eq!((opaque.protocol, opaque.local, opaque.remote), (47, 0, 0));
        assert!(!opaque.is_rewritable());
    }

    #[test]
    fn truncated_mismatched_and_authenticated_transports_are_refused() {
        for (protocol, header_len) in [(TCP, 20), (UDP, 8), (ICMP, 8)] {
            let mut header = vec![0; header_len];
            header[0] = 8;
            let packet = ipv4(protocol, &header);
            assert!(ids(&packet, Direction::Forward).is_some());
            // The first four bytes alone used to pass the TCP/UDP bound.
            for len in [24, 20 + header_len - 1] {
                assert!(ids(&packet[..len], Direction::Forward).is_none());
            }
        }
        // ICMP Echo is only meaningful in its own IP family.
        let echo = [128, 0, 0, 0, 0, 1, 0, 0];
        assert!(ids(&ipv6(ICMP, &echo), Direction::Forward).is_none());
        assert!(ids(&ipv4(ICMPV6, &echo), Direction::Forward).is_none());
        assert!(ids(&ipv4(AH, &[0; 12]), Direction::Forward).is_none());
        let mut authenticated = vec![UDP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        authenticated.extend_from_slice(&[0, 53, 0, 53, 0, 8, 0, 0]);
        let ah6 = ipv6(AH, &authenticated);
        let walked = transport(&ah6).unwrap();
        assert_eq!((walked.protocol, walked.offset), (UDP, 52));
        assert!(walked.authenticated);
        assert!(ids(&ah6, Direction::Return).is_none());
    }

    #[test]
    fn malformed_ip_headers_and_non_initial_fragments_have_no_transport() {
        assert_eq!(IpView::parse(&[]), None);
        assert_eq!(IpView::parse(&[0x45; 19]), None);
        assert_eq!(IpView::parse(&[0x55; 20]), None);
        let mut short_ihl = ipv4(UDP, &[0; 8]);
        short_ihl[0] = 0x44;
        assert_eq!(IpView::parse(&short_ihl), None);
        let mut long_ihl = ipv4(UDP, &[0; 8]);
        long_ihl[0] = 0x4f;
        assert_eq!(IpView::parse(&long_ihl), None);

        let whole = IpView::parse(&ipv4(UDP, &[0; 8])).unwrap();
        assert_eq!(
            (whole.source, whole.destination),
            ("10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap())
        );
        assert!(whole.unfragmented().is_some());

        // A first fragment (MF set, offset zero) still carries the header.
        let mut fragment = ipv4(UDP, &[0; 8]);
        fragment[6] = 0x20;
        let first = IpView::parse(&fragment).unwrap();
        assert!(first.transport.unwrap().fragment);
        assert!(first.unfragmented().is_none());
        fragment[6..8].copy_from_slice(&1_u16.to_be_bytes());
        let later = IpView::parse(&fragment).unwrap();
        assert_eq!(later.transport, None);
        assert_eq!(later.destination, "192.0.2.1".parse::<IpAddr>().unwrap());

        assert_eq!(IpView::parse(&[0x60; 39]), None);
        let fixed = IpView::parse(&ipv6(UDP, &[])).unwrap();
        assert_eq!(fixed.source, IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(fixed.transport.unwrap().offset, 40);
    }

    #[test]
    fn ipv6_walk_skips_extensions_and_refuses_later_fragments() {
        let extension = ipv6(
            HOP_BY_HOP,
            &[UDP, 0, 0, 0, 0, 0, 0, 0, 0, 53, 0x9c, 0x40, 0, 0, 0, 0],
        );
        let located = transport(&extension).unwrap();
        assert_eq!((located.offset, located.protocol), (48, UDP));
        assert_eq!(ids(&extension, Direction::Forward).unwrap().local, 53);
        // An extension header extending past the packet leaves no transport.
        let mut overrun = extension.clone();
        overrun[41] = 0xff;
        assert_eq!(transport(&overrun), None);
        assert!(IpView::parse(&overrun).is_some());

        let mut fragment = ipv6(
            FRAGMENT,
            &[UDP, 0, 0, 0, 0, 0, 0, 0, 0, 53, 0x9c, 0x40, 0, 0, 0, 0],
        );
        let first = transport(&fragment).unwrap();
        assert_eq!(
            (first.offset, first.protocol, first.fragment),
            (48, UDP, true)
        );
        fragment[42..44].copy_from_slice(&8_u16.to_be_bytes());
        assert_eq!(transport(&fragment), None);

        assert_eq!(transport(&ipv6(HOP_BY_HOP, &[UDP])), None);
        assert_eq!(transport(&ipv6(AH, &[UDP])), None);
        assert_eq!(transport(&ipv6(FRAGMENT, &[UDP, 0, 0, 0, 0, 0, 0])), None);
    }

    #[test]
    fn ipv6_walk_follows_eight_extension_headers() {
        let chain = |count: usize| {
            let mut payload = Vec::new();
            for index in 0..count {
                let next = if index + 1 == count { UDP } else { HOP_BY_HOP };
                payload.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
            }
            payload.extend_from_slice(&[0x9c, 0x40, 0, 53, 0, 8, 0, 0]);
            ipv6(HOP_BY_HOP, &payload)
        };
        let eight = transport(&chain(8)).unwrap();
        assert_eq!((eight.protocol, eight.offset), (UDP, 40 + 64));
        assert!(ids(&chain(8), Direction::Forward).is_some());
        // Past the bound the next extension header is reported as is, and
        // it is never translatable.
        let nine = chain(9);
        let exhausted = transport(&nine).unwrap();
        assert_eq!(
            (exhausted.protocol, exhausted.offset),
            (HOP_BY_HOP, 40 + 64)
        );
        assert!(ids(&nine, Direction::Forward).is_none());
        // The same numbers are opaque IPv4 protocols.
        assert!(ids(&ipv4(HOP_BY_HOP, &[]), Direction::Forward).is_some());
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
            ids(&packet, direction).unwrap().rewrite(&mut packet, 1234);
            assert_eq!(sum(&packet[20..]), 0, "checksum must stay valid");
        }
        assert_eq!((read(&packet, 20), read(&packet, 22)), (1234, 1234));

        let mut echo = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        let checksum = sum(&echo);
        echo[2..4].copy_from_slice(&checksum.to_be_bytes());
        let mut packet = ipv4(ICMP, &echo);
        ids(&packet, Direction::Forward)
            .unwrap()
            .rewrite(&mut packet, 77);
        assert_eq!(read(&packet, 24), 77);
        assert_eq!(sum(&packet[20..]), 0);
    }

    #[test]
    fn rewrite_preserves_absent_udp_checksums_and_never_emits_zero() {
        let mut ipv4_udp = ipv4(UDP, &[0x9c, 0x40, 0, 53, 0, 8, 0, 0]);
        ids(&ipv4_udp, Direction::Forward)
            .unwrap()
            .rewrite(&mut ipv4_udp, 1234);
        assert_eq!((read(&ipv4_udp, 20), read(&ipv4_udp, 26)), (1234, 0));

        // IPv6 UDP checksums are mandatory; old = 0xffff, replacement =
        // 0xffff and a zero checksum fold to zero, which is sent as 0xffff.
        let mut ipv6_udp = ipv6(UDP, &[0xff, 0xff, 0, 53, 0, 8, 0, 0]);
        ids(&ipv6_udp, Direction::Forward)
            .unwrap()
            .rewrite(&mut ipv6_udp, 0xffff);
        assert_eq!(read(&ipv6_udp, 46), 0xffff);

        let mut opaque = ipv4(47, &[1, 2, 3, 4]);
        let unchanged = opaque.clone();
        ids(&opaque, Direction::Forward)
            .unwrap()
            .rewrite(&mut opaque, 9);
        assert_eq!(opaque, unchanged);
    }

    fn rewrite(packet: &mut [u8], source: &str, destination: &str) -> bool {
        IpView::parse(packet).unwrap().rewrite_addresses(
            packet,
            source.parse().unwrap(),
            destination.parse().unwrap(),
        )
    }

    #[test]
    fn ipv4_address_rewrite_updates_header_and_transport_checksums() {
        let mut udp = ipv4(UDP, &[0, 53, 0x9c, 0x40, 0, 8, 0, 0]);
        udp[2..4].copy_from_slice(&28_u16.to_be_bytes());
        let header = checksum::of(&udp[..20]);
        udp[10..12].copy_from_slice(&header.to_be_bytes());
        // An absent IPv4 UDP checksum stays absent.
        assert!(rewrite(&mut udp, "100.64.0.1", "192.0.2.9"));
        let view = IpView::parse(&udp).unwrap();
        assert_eq!(
            (view.source, view.destination),
            ("100.64.0.1".parse().unwrap(), "192.0.2.9".parse().unwrap())
        );
        assert_eq!(checksum::of(&udp[..20]), 0);
        assert_eq!(read(&udp, 26), 0);

        let mut tcp = ipv4(TCP, &[0; 20]);
        let checksum = checksum::transport(&tcp, 20, TCP);
        tcp[36..38].copy_from_slice(&checksum.to_be_bytes());
        assert!(rewrite(&mut tcp, "100.64.0.1", "192.0.2.9"));
        let stored = read(&tcp, 36);
        tcp[36..38].fill(0);
        assert_eq!(stored, checksum::transport(&tcp, 20, TCP));

        let mut options = vec![0_u8; 32];
        options[0] = 0x46;
        options[9] = UDP;
        assert!(rewrite(&mut options, "10.0.0.2", "10.0.0.3"));
        assert_eq!(checksum::of(&options[..24]), 0);
    }

    #[test]
    fn address_rewrite_refuses_mixed_families_ah_and_missing_transports() {
        let mut udp = ipv4(UDP, &[0; 8]);
        let original = udp.clone();
        assert!(!rewrite(&mut udp, "2001:db8::1", "192.0.2.2"));
        assert!(!rewrite(&mut udp, "2001:db8::1", "2001:db8::2"));
        assert_eq!(udp, original);
        let mut ah = ipv4(AH, &[0; 12]);
        assert!(!rewrite(&mut ah, "10.0.0.2", "10.0.0.3"));
        let mut authenticated = vec![UDP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        authenticated.extend_from_slice(&[0, 53, 0, 53, 0, 8, 0, 0]);
        let mut ah6 = ipv6(AH, &authenticated);
        assert!(!rewrite(&mut ah6, "2001:db8::2", "2001:db8::3"));
        let mut later_fragment = ipv4(UDP, &[0; 8]);
        later_fragment[6..8].copy_from_slice(&1_u16.to_be_bytes());
        assert!(!rewrite(&mut later_fragment, "10.0.0.2", "10.0.0.3"));
        let mut truncated = ipv6(HOP_BY_HOP, &[UDP]);
        assert!(!rewrite(&mut truncated, "2001:db8::2", "2001:db8::3"));
    }

    #[test]
    fn ipv6_address_rewrite_updates_pseudo_header_checksums_per_protocol() {
        for (protocol, payload_len, field) in [
            (UDP, 8, 6),
            (UDP_LITE, 8, 6),
            (DCCP, 16, 6),
            (TCP, 20, 16),
            (ICMPV6, 8, 2),
        ] {
            let mut packet = ipv6(protocol, &vec![0x5a; payload_len]);
            packet[40 + field..42 + field].fill(0);
            let checksum = checksum::transport(&packet, 40, protocol);
            packet[40 + field..42 + field].copy_from_slice(&checksum.to_be_bytes());
            assert!(rewrite(&mut packet, "2001:db8::3", "2001:db8::4"));
            assert_eq!(ipv6_pseudo_header_sum(&packet, protocol), 0, "{protocol}");
        }
        // Extensions are walked; opaque protocols only change addresses.
        let mut extension = ipv6(HOP_BY_HOP, &[47, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]);
        assert!(rewrite(&mut extension, "2001:db8::3", "2001:db8::4"));
        assert_eq!(&extension[48..], &[1, 2, 3, 4]);
        assert_eq!(
            IpView::parse(&extension).unwrap().destination,
            "2001:db8::4".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn address_rewrite_sends_a_zero_result_as_0xffff_only_for_udp() {
        // ~(~0x0001 + ~0x0001 + 0x0002) folds to zero.
        for (protocol, field, expected) in [(UDP, 46, 0xffff), (TCP, 56, 0)] {
            let mut packet = ipv6(protocol, &[0; 20]);
            packet[field..field + 2].copy_from_slice(&1_u16.to_be_bytes());
            assert!(rewrite(&mut packet, "::1", "2001:db8::2"));
            assert_eq!(read(&packet, field), expected, "{protocol}");
        }
    }
}
