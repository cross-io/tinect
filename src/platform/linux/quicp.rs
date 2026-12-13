//! Linux raw IP transport for fake TCP and the nftables guard that keeps the
//! kernel from resetting its connections.

use super::nft::{INET, OwnedTables, RuleExt, add_base_chain, replace_owned_tables};
use crate::platform::{PlatformError, set_socket_option};
use nftnl::expr::{CmpOp, Meta};
use nftnl::{Batch, ChainType, Hook, MsgType, Rule, nft_expr};
use parking_lot::Mutex;
use std::{
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    task::{Context, Poll},
};
use tokio::io::unix::AsyncFd;

/// Linux raw IP transport. Packet shape and fake-TCP state remain in
/// `carrier`; this platform boundary owns all raw socket I/O.
pub struct RawTcpSocket {
    // Fields drop in declaration order, so the RST guard is removed before
    // the socket closes.
    transport: Transport,
    inner: AsyncFd<OwnedFd>,
    family: AddressFamily,
    local: SocketAddr,
    /// Receive space reused by every read; packets are copied out of it.
    buffer: Mutex<Vec<u8>>,
}

impl fmt::Debug for RawTcpSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RawTcpSocket")
            .field("transport", &self.transport)
            .field("inner", &self.inner)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

/// What carries the fake-TCP packets.
#[derive(Debug)]
enum Transport {
    /// A raw IP socket, whose fake-TCP port the guard keeps the kernel from
    /// resetting.
    Raw { _rst_guard: RstGuard },
    /// The UDP-backed test double.
    #[cfg(test)]
    Udp,
}

impl Transport {
    /// Raw IP sockets ignore the sockaddr port, which lives in the IP
    /// payload; the UDP test double routes datagrams by it.
    fn routes_by_port(&self) -> bool {
        match self {
            Self::Raw { .. } => false,
            #[cfg(test)]
            Self::Udp => true,
        }
    }
}

const RAW_SOCKET_BUFFER_SIZE: libc::c_int = 16 * 1024 * 1024;
const MAX_PACKET_SIZE: usize = 65_535;
/// The IPv6 header the receive path reconstructs; see [`RawTcpSocket::recv_ipv6`].
const IPV6_HEADER_LEN: usize = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    fn for_address(address: SocketAddr) -> io::Result<Self> {
        match address {
            SocketAddr::V4(_) => Ok(Self::Ipv4),
            SocketAddr::V6(address) if address.scope_id() == 0 => Ok(Self::Ipv6),
            SocketAddr::V6(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "fake TCP does not support IPv6 link-local scope IDs",
            )),
        }
    }

    fn domain(self) -> libc::c_int {
        match self {
            Self::Ipv4 => libc::AF_INET,
            Self::Ipv6 => libc::AF_INET6,
        }
    }

    fn unspecified(self) -> SocketAddr {
        match self {
            Self::Ipv4 => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            Self::Ipv6 => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
        }
    }
}

impl RawTcpSocket {
    /// Opens the raw transport and reserves a stable fake-TCP source port.
    ///
    /// A raw socket cannot be bound like a normal TCP socket.  When the
    /// configuration uses port zero, obtain an ephemeral port once so all
    /// packets in this endpoint share a non-zero 4-tuple.
    pub fn open(
        requested_local: SocketAddr,
        configured_mark: Option<u32>,
    ) -> io::Result<(Self, SocketAddr)> {
        let family = AddressFamily::for_address(requested_local)?;
        let mut local = requested_local;
        if local.port() == 0 {
            let socket = UdpSocket::bind(family.unspecified())?;
            local.set_port(socket.local_addr()?.port());
        }
        let rst_guard = RstGuard::install(local.port(), configured_mark)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let socket = raw_tcp_socket(family, configured_mark)?;
        let transport = Transport::Raw {
            _rst_guard: rst_guard,
        };
        Ok((Self::new(transport, socket, family, local)?, local))
    }

    fn new(
        transport: Transport,
        socket: OwnedFd,
        family: AddressFamily,
        local: SocketAddr,
    ) -> io::Result<Self> {
        Ok(Self {
            transport,
            inner: AsyncFd::new(socket)?,
            family,
            local,
            buffer: Mutex::new(vec![0; MAX_PACKET_SIZE]),
        })
    }

    pub fn try_send(&self, packet: &[u8], destination: SocketAddr) -> io::Result<()> {
        match (self.family, destination) {
            (AddressFamily::Ipv4, SocketAddr::V4(destination)) => {
                let address = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: self.sockaddr_port(destination.port()),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(destination.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                self.send_to(
                    packet,
                    (&address as *const libc::sockaddr_in).cast(),
                    std::mem::size_of_val(&address) as libc::socklen_t,
                )
            }
            (AddressFamily::Ipv6, SocketAddr::V6(destination)) if destination.scope_id() == 0 => {
                let address = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: self.sockaddr_port(destination.port()),
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: destination.ip().octets(),
                    },
                    sin6_scope_id: 0,
                };
                self.send_to(
                    packet,
                    (&address as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of_val(&address) as libc::socklen_t,
                )
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw fake-TCP socket and destination address family differ",
            )),
        }
    }

    /// The network-order sockaddr port for a datagram to `port`.
    fn sockaddr_port(&self, port: u16) -> u16 {
        if self.transport.routes_by_port() {
            port.to_be()
        } else {
            0
        }
    }

    /// Builds a UDP-backed stand-in so carrier unit tests can exercise the
    /// fake-TCP session table without raw-socket privileges.  Datagrams are
    /// delivered nowhere useful; only the syscall surface is shared.
    #[cfg(test)]
    pub(crate) fn udp_backed_for_test(bind: SocketAddr) -> io::Result<(Self, SocketAddr)> {
        Self::udp_backed(bind, false)
    }

    /// The UDP stand-in, optionally with `IPV6_RECVPKTINFO` enabled so tests
    /// can exercise the ancillary-data destination lookup.
    #[cfg(test)]
    fn udp_backed(bind: SocketAddr, recv_pktinfo: bool) -> io::Result<(Self, SocketAddr)> {
        let family = AddressFamily::for_address(bind)?;
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        if recv_pktinfo {
            set_socket_option(
                &socket,
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                1 as libc::c_int,
            )?;
        }
        let local = socket.local_addr()?;
        Ok((
            Self::new(Transport::Udp, socket.into(), family, local)?,
            local,
        ))
    }

    fn send_to(
        &self,
        packet: &[u8],
        address: *const libc::sockaddr,
        address_len: libc::socklen_t,
    ) -> io::Result<()> {
        let sent = unsafe {
            libc::sendto(
                self.inner.get_ref().as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                0,
                address,
                address_len,
            )
        };
        if sent == packet.len() as isize {
            Ok(())
        } else if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short raw IP write",
            ))
        }
    }
    /// Blocking-style poll: waits until at least one raw IP packet is ready.
    pub fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<io::Result<Vec<u8>>> {
        loop {
            let mut ready = std::task::ready!(self.inner.poll_read_ready(cx))?;
            if let Ok(result) = ready.try_io(|_| self.recv(0)) {
                return Poll::Ready(result);
            }
        }
    }

    /// Non-blocking drain helper for batching after a successful `poll_recv`.
    /// Returns `Ok(None)` when the socket has no more packets ready.
    pub fn try_recv(&self) -> io::Result<Option<Vec<u8>>> {
        match self.recv(libc::MSG_DONTWAIT) {
            Ok(packet) => Ok(Some(packet)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn recv(&self, flags: libc::c_int) -> io::Result<Vec<u8>> {
        let fd = self.inner.get_ref().as_raw_fd();
        let mut buffer = self.buffer.lock();
        let length = match self.family {
            AddressFamily::Ipv4 => {
                let length =
                    unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), flags) };
                if length < 0 {
                    return Err(io::Error::last_os_error());
                }
                length as usize
            }
            AddressFamily::Ipv6 => self.recv_ipv6(fd, &mut buffer, flags)?,
        };
        Ok(buffer[..length].to_vec())
    }

    /// Linux delivers only the TCP segment on an IPv6 raw TCP socket.
    /// Receives it behind room for the IPv6 header the fake-TCP decoder
    /// expects, then reconstructs that header from the peer address and
    /// PKTINFO. Returns the packet length.
    fn recv_ipv6(&self, fd: RawFd, packet: &mut [u8], flags: libc::c_int) -> io::Result<usize> {
        let (header, segment) = packet.split_at_mut(IPV6_HEADER_LEN);
        unsafe {
            let mut source = std::mem::zeroed::<libc::sockaddr_in6>();
            let mut iov = libc::iovec {
                iov_base: segment.as_mut_ptr().cast(),
                iov_len: segment.len(),
            };
            let mut control = [0_u8; 128];
            // `msghdr` carries libc-private padding fields on musl, so
            // initialise it first and assign only its portable public fields.
            let mut message = std::mem::zeroed::<libc::msghdr>();
            message.msg_name = (&mut source as *mut libc::sockaddr_in6).cast();
            message.msg_namelen = std::mem::size_of_val(&source) as libc::socklen_t;
            message.msg_iov = &mut iov;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = control.len() as _;
            let len = libc::recvmsg(fd, &mut message, flags);
            if len < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut destination = None;
            let mut cmsg = libc::CMSG_FIRSTHDR(&message);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                    && (*cmsg).cmsg_type == libc::IPV6_PKTINFO
                {
                    let pktinfo = libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo;
                    destination = Some((*pktinfo).ipi6_addr);
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&message, cmsg);
            }
            let destination = destination.unwrap_or_else(|| match self.local {
                SocketAddr::V6(local) if !local.ip().is_unspecified() => libc::in6_addr {
                    s6_addr: local.ip().octets(),
                },
                _ => libc::in6_addr { s6_addr: [0; 16] },
            });

            header[0] = 0x60;
            header[1] = 0;
            header[2] = 0;
            header[3] = 0;
            header[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            header[6] = libc::IPPROTO_TCP as u8;
            header[7] = 64;
            header[8..24].copy_from_slice(&source.sin6_addr.s6_addr);
            header[24..40].copy_from_slice(&destination.s6_addr);
            Ok(IPV6_HEADER_LEN + len as usize)
        }
    }

    pub fn poll_writable(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut ready = std::task::ready!(self.inner.poll_write_ready(cx))?;
        ready.clear_ready();
        Poll::Ready(Ok(()))
    }
    /// Selects the kernel-routed source address without sending a packet.
    /// This is needed when a fake-TCP endpoint listens on an unspecified
    /// address, since the IP header must still contain a concrete source.
    pub fn source_addr_for(&self, remote: SocketAddr, port: u16) -> io::Result<SocketAddr> {
        if AddressFamily::for_address(remote)? != self.family {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "raw fake-TCP socket and destination address family differ",
            ));
        }
        let socket = UdpSocket::bind(self.family.unspecified())?;
        socket.connect(remote)?;
        let mut local = socket.local_addr()?;
        local.set_port(port);
        Ok(local)
    }
}

/// A configured raw TCP socket of `family` that sends its own IP headers.
fn raw_tcp_socket(family: AddressFamily, mark: Option<u32>) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            family.domain(),
            libc::SOCK_RAW | libc::SOCK_NONBLOCK,
            libc::IPPROTO_TCP,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened descriptor nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        set_socket_option(&socket, libc::SOL_SOCKET, option, RAW_SOCKET_BUFFER_SIZE)?;
    }
    let enabled: libc::c_int = 1;
    if family == AddressFamily::Ipv6 {
        set_socket_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, enabled)?;
    }
    if let Some(mark) = mark {
        set_socket_option(&socket, libc::SOL_SOCKET, libc::SO_MARK, mark)?;
    }
    let (level, option) = match family {
        AddressFamily::Ipv4 => (libc::IPPROTO_IP, libc::IP_HDRINCL),
        AddressFamily::Ipv6 => (libc::IPPROTO_IPV6, libc::IPV6_HDRINCL),
    };
    set_socket_option(&socket, level, option, enabled)?;
    Ok(socket)
}

/// The nftables guard of one fake-TCP port, removed on drop.
#[derive(Debug)]
struct RstGuard(OwnedTables);

impl RstGuard {
    /// Suppresses only kernel-generated TCP RST packets for a fake-TCP
    /// listener. When configured, packets emitted by the fake-TCP raw socket
    /// carry `socket_mark` and are therefore excluded from the guard. Without
    /// a mark, the guard retains the legacy behavior of dropping all matching
    /// RSTs.
    fn install(port: u16, socket_mark: Option<u32>) -> Result<Self, PlatformError> {
        let tables = rst_guard_tables(port);
        let batch = build_rst_guard(tables.name(), port, socket_mark);
        tables.install(batch).map(Self)
    }
}

impl Drop for RstGuard {
    fn drop(&mut self) {
        if let Err(error) = self.0.delete() {
            tracing::warn!(table = self.0.name(), %error, "failed to remove the fake-TCP RST guard");
        }
    }
}

fn build_rst_guard(
    table: &str,
    port: u16,
    socket_mark: Option<u32>,
) -> Result<Batch, PlatformError> {
    replace_owned_tables(table, INET, |batch, [table]| {
        let output = add_base_chain(batch, table, c"output", Hook::Out, 0, ChainType::Filter);
        let mut rule = Rule::new(&output).meta(Meta::L4Proto, CmpOp::Eq, libc::IPPROTO_TCP as u8);
        if let Some(socket_mark) = socket_mark {
            rule = rule.meta(Meta::Mark { set: false }, CmpOp::Neq, socket_mark);
        }
        // TCP ports are stored in network byte order in the transport header;
        // nftnl's integer serializer uses native-endian bytes. Match the RST
        // bit explicitly: the nftnl payload API takes byte offsets despite the
        // historical `*_bits` field names, and flags are byte 13 of the TCP
        // header. A one-byte bitwise expression preserves all other flags
        // (ACK, ECN, ...), matching both bare RST and RST|ACK.
        let rule = rule
            .with(&nft_expr!(payload tcp sport))
            .with(&nft_expr!(cmp == port.to_be()))
            .with(&nft_expr!(payload_raw th 13, 1))
            .with(&nft_expr!(bitwise mask 0x04_u8, xor 0_u8))
            .with(&nft_expr!(cmp == 0x04_u8))
            .with(&nft_expr!(verdict drop));
        batch.add(&rule, MsgType::Add);
        Ok(())
    })
}

fn rst_guard_tables(port: u16) -> OwnedTables {
    OwnedTables::new(format!("tinect_quicp_rst_{port}"), &INET)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::tests::socket_mark;
    use super::*;
    use crate::platform::linux::nft::{assert_replaces_owned_tables, batch_digest, send_nft_batch};

    #[test]
    fn rst_guard_is_an_atomically_replaced_pinned_ruleset() {
        let table = rst_guard_tables(45681);
        let build = |mark| build_rst_guard(table.name(), 45681, mark).unwrap();
        assert_replaces_owned_tables(build(Some(7)), &INET);
        // See `rulesets_are_pinned_to_their_netlink_transactions`.
        assert_eq!(
            [batch_digest(build(Some(7))), batch_digest(build(None))],
            [
                "2c99d8e0a413ece5c64bfce4e0f2c2a3a338dadcaf1e9f8870404f1232026274",
                "a0d9ea05eec718210305efdd8653a5797ec0ff0deea41de4cf0efecca66fd884",
            ]
        );
    }

    #[test]
    fn address_family_matches_socket_address_and_rejects_scope_ids() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        assert_eq!(AddressFamily::for_address(v4).unwrap(), AddressFamily::Ipv4);
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(AddressFamily::for_address(v6).unwrap(), AddressFamily::Ipv6);
        let scoped: SocketAddr = "[fe80::1%3]:443".parse().unwrap();
        let error = AddressFamily::for_address(scoped).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(AddressFamily::Ipv4.domain(), libc::AF_INET);
        assert_eq!(AddressFamily::Ipv6.domain(), libc::AF_INET6);
    }

    #[test]
    fn udp_backed_socket_covers_send_recv_and_source_selection() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let (socket, local) =
            RawTcpSocket::udp_backed_for_test("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(local.is_ipv4());
        assert_ne!(local.port(), 0);

        // Address-family mismatches are rejected before any syscall.
        assert_eq!(
            socket
                .try_send(b"x", "[::1]:443".parse().unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(
            socket
                .source_addr_for("[::1]:443".parse().unwrap(), 1)
                .is_err()
        );
        assert!(
            socket
                .source_addr_for("[fe80::1%3]:443".parse().unwrap(), 1)
                .is_err()
        );
        let source = socket
            .source_addr_for("127.0.0.1:443".parse().unwrap(), 1234)
            .unwrap();
        assert_eq!(source.port(), 1234);

        // An idle socket drains to None. The successful raw send path
        // cannot be exercised through the UDP stand-in: the kernel
        // rejects a UDP destination port of zero, which `try_send`
        // hardcodes because the port lives in the IP payload.
        assert!(socket.try_recv().unwrap().is_none());

        // Feed the socket through a regular UDP sender so the receive
        // path has a real datagram to decode.
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"hello", local).unwrap();
        let received = runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                std::future::poll_fn(|cx| socket.poll_recv(cx)),
            )
            .await
            .unwrap()
            .unwrap()
        });
        assert_eq!(received, b"hello");

        sender.send_to(b"again", local).unwrap();
        runtime.block_on(async {
            let packet = std::future::poll_fn(|cx| socket.poll_recv(cx))
                .await
                .unwrap();
            assert_eq!(packet, b"again");
            std::future::poll_fn(|cx| socket.poll_writable(cx))
                .await
                .unwrap();
        });

        assert_eq!(socket_mark(socket.inner.get_ref()).unwrap(), 0);
    }

    #[test]
    fn udp_backed_ipv6_socket_reconstructs_headers_on_receive() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let (socket, local) =
            RawTcpSocket::udp_backed_for_test("[::1]:0".parse().unwrap()).unwrap();
        assert!(local.is_ipv6());

        assert!(
            socket
                .try_send(b"x", "127.0.0.1:443".parse().unwrap())
                .is_err()
        );
        let source = socket
            .source_addr_for("[::1]:443".parse().unwrap(), 4321)
            .unwrap();
        assert_eq!(source.port(), 4321);

        assert!(socket.try_recv().unwrap().is_none());
        let sender = UdpSocket::bind("[::1]:0").unwrap();
        sender.send_to(b"v6payload", local).unwrap();
        let packet = runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                std::future::poll_fn(|cx| socket.poll_recv(cx)),
            )
            .await
            .unwrap()
            .unwrap()
        });
        assert_eq!(packet[0], 0x60);
        assert_eq!(packet[6], libc::IPPROTO_TCP as u8);
        assert_eq!(packet[7], 64);
        assert_eq!(
            u16::from_be_bytes([packet[4], packet[5]]) as usize,
            b"v6payload".len()
        );
        assert_eq!(&packet[8..24], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&packet[24..40], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&packet[40..], b"v6payload");
    }

    #[test]
    fn udp_backed_ipv6_pktinfo_supplies_the_destination_address() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let (socket, local) = RawTcpSocket::udp_backed("[::1]:0".parse().unwrap(), true).unwrap();
        assert!(local.is_ipv6());

        let sender = UdpSocket::bind("[::1]:0").unwrap();
        sender.send_to(b"pktinfo", local).unwrap();
        let packet = runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                std::future::poll_fn(|cx| socket.poll_recv(cx)),
            )
            .await
            .unwrap()
            .unwrap()
        });
        assert_eq!(packet[0], 0x60);
        assert_eq!(&packet[8..24], Ipv6Addr::LOCALHOST.octets());
        // The destination comes from the IPV6_PKTINFO control message.
        assert_eq!(&packet[24..40], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&packet[40..], b"pktinfo");
    }

    #[test]
    fn udp_backed_ipv6_wildcard_local_falls_back_to_zero_destination() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let (socket, local) = RawTcpSocket::udp_backed_for_test("[::]:0".parse().unwrap()).unwrap();
        assert!(local.ip().is_unspecified());

        let sender = UdpSocket::bind("[::1]:0").unwrap();
        let target = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, local.port(), 0, 0));
        sender.send_to(b"wildcard", target).unwrap();
        let packet = runtime.block_on(async {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                std::future::poll_fn(|cx| socket.poll_recv(cx)),
            )
            .await
            .unwrap()
            .unwrap()
        });
        // Without PKTINFO and with an unspecified local address, the
        // reconstructed header carries the all-zero destination.
        assert_eq!(&packet[8..24], Ipv6Addr::LOCALHOST.octets());
        assert_eq!(&packet[24..40], &[0; 16]);
        assert_eq!(&packet[40..], b"wildcard");
    }

    #[test]
    fn fake_tcp_socket_mark_is_configurable() {
        if crate::platform::effective_uid() != 0 {
            return;
        }
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let (socket, _) = RawTcpSocket::open("127.0.0.1:0".parse().unwrap(), Some(18)).unwrap();
        assert_eq!(socket_mark(socket.inner.get_ref()).unwrap(), 18);
    }

    #[test]
    fn raw_tcp_socket_covers_families_source_selection_and_polling() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let (socket, local) = RawTcpSocket::open("0.0.0.0:0".parse().unwrap(), None).unwrap();
        assert_ne!(local.port(), 0);
        assert!(
            socket
                .source_addr_for("127.0.0.1:443".parse().unwrap(), local.port())
                .is_ok()
        );
        assert!(
            socket
                .source_addr_for("[::1]:443".parse().unwrap(), local.port())
                .is_err()
        );
        assert!(socket.try_send(&[], "[::1]:443".parse().unwrap()).is_err());
        let _ = socket.try_recv().unwrap();
        runtime.block_on(async {
            std::future::poll_fn(|cx| socket.poll_writable(cx))
                .await
                .unwrap();
        });

        let (socket6, local6) = RawTcpSocket::open("[::1]:0".parse().unwrap(), None).unwrap();
        assert!(local6.is_ipv6());
        assert!(
            socket6
                .source_addr_for("[::1]:443".parse().unwrap(), local6.port())
                .is_ok()
        );
        assert!(
            socket6
                .source_addr_for("127.0.0.1:443".parse().unwrap(), local6.port())
                .is_err()
        );
        assert!(
            socket6
                .try_send(&[], "127.0.0.1:443".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn quicp_rst_guard_install_cleanup_and_error_paths() {
        if crate::platform::effective_uid() == 0 {
            let Some(_network_namespace) = crate::test_support::privileged_network_namespace()
            else {
                return;
            };
            for (port, mark) in [(45678, Some(7)), (45679, None)] {
                drop(RstGuard::install(port, mark).unwrap());
                // Dropping the guard deleted its table.
                assert!(rst_guard_tables(port).delete().is_err());
            }
            return;
        }
        // Without CAP_NET_ADMIN the kernel rejects both the install batch and
        // the cleanup.
        assert!(RstGuard::install(45678, Some(7)).is_err());
        assert!(rst_guard_tables(45678).delete().is_err());
    }

    #[test]
    fn quicp_raw_socket_open_requires_netlink_privileges() {
        if crate::platform::effective_uid() == 0 {
            return;
        }
        // Port zero reserves an ephemeral UDP port first; the rst-guard
        // install then fails and the error is propagated as `io::Error`.
        let error = RawTcpSocket::open("127.0.0.1:0".parse().unwrap(), None);
        assert!(error.is_err());
    }

    #[test]
    fn quicp_rst_guard_install_replaces_a_conflicting_leftover_table() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let port = 45680_u16;
        // A leftover table holding a regular chain named "output" conflicts
        // with the guard's base chain; appending to it was rejected.
        let table_name = std::ffi::CString::new(rst_guard_tables(port).name()).unwrap();
        let table = nftnl::Table::new(&table_name, nftnl::ProtoFamily::Inet);
        let chain = nftnl::Chain::new(c"output", &table);
        let mut batch = nftnl::Batch::new();
        batch.add(&table, nftnl::MsgType::Add);
        batch.add(&chain, nftnl::MsgType::Add);
        send_nft_batch(batch.finalize()).unwrap();

        // A crashed predecessor leaves its live guard behind, and a restart
        // replaces it as well.
        std::mem::forget(RstGuard::install(port, None).unwrap());
        drop(RstGuard::install(port, Some(7)).unwrap());
        // One delete removed the whole table.
        assert!(rst_guard_tables(port).delete().is_err());
    }

    #[test]
    fn quicp_raw_socket_rejects_link_local_scope_ids() {
        let error = RawTcpSocket::open("[fe80::1%3]:1234".parse().unwrap(), None).unwrap_err();
        assert!(error.to_string().contains("link-local scope"));
    }
}
