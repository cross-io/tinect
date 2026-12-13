//! Linux raw IP transport for fake TCP and the nftables guard that keeps the
//! kernel from resetting its connections.

use super::nft::{INET, OwnedTables, RuleExt, add_base_chain, replace_owned_tables};
use crate::platform::PlatformError;
use nftnl::expr::{CmpOp, Meta};
use nftnl::{Batch, ChainType, Hook, MsgType, Rule, nft_expr};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    os::fd::{AsRawFd, RawFd},
    task::{Context, Poll},
};
use tokio::io::unix::AsyncFd;

#[derive(Debug)]
struct Fd(RawFd);
impl AsRawFd for Fd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}
impl Drop for Fd {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Linux raw IP transport. Packet shape and fake-TCP state remain in
/// `carrier`; this platform boundary owns all raw socket I/O.
#[derive(Debug)]
pub struct RawTcpSocket {
    inner: AsyncFd<Fd>,
    family: AddressFamily,
    local: SocketAddr,
    rst_guard_port: u16,
}

const RAW_SOCKET_BUFFER_SIZE: libc::c_int = 16 * 1024 * 1024;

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
            let wildcard = match family {
                AddressFamily::Ipv4 => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                AddressFamily::Ipv6 => {
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
                }
            };
            let socket = UdpSocket::bind(wildcard)?;
            local.set_port(socket.local_addr()?.port());
        }
        let port = local.port();
        install_rst_guard(port, configured_mark)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let fd = unsafe {
            libc::socket(
                family.domain(),
                libc::SOCK_RAW | libc::SOCK_NONBLOCK,
                libc::IPPROTO_TCP,
            )
        };
        if fd < 0 {
            let error = io::Error::last_os_error();
            let _ = cleanup_rst_guard(port);
            return Err(error);
        }
        for option in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
            let result = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    option,
                    (&RAW_SOCKET_BUFFER_SIZE as *const libc::c_int).cast(),
                    std::mem::size_of_val(&RAW_SOCKET_BUFFER_SIZE) as libc::socklen_t,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                let _ = cleanup_rst_guard(port);
                return Err(error);
            }
        }
        if family == AddressFamily::Ipv6 {
            let enabled: libc::c_int = 1;
            let result = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_RECVPKTINFO,
                    (&enabled as *const libc::c_int).cast(),
                    std::mem::size_of_val(&enabled) as libc::socklen_t,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                let _ = cleanup_rst_guard(port);
                return Err(error);
            }
        }
        let enabled: libc::c_int = 1;
        if let Some(mark) = configured_mark {
            let result = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    (&mark as *const u32).cast(),
                    std::mem::size_of_val(&mark) as libc::socklen_t,
                )
            };
            if result < 0 {
                let error = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                let _ = cleanup_rst_guard(port);
                return Err(error);
            }
        }
        let (level, option) = match family {
            AddressFamily::Ipv4 => (libc::IPPROTO_IP, libc::IP_HDRINCL),
            // Linux exposes IPV6_HDRINCL in the UAPI but libc does not
            // expose it consistently across supported distributions.
            AddressFamily::Ipv6 => (libc::IPPROTO_IPV6, 36),
        };
        let result = unsafe {
            libc::setsockopt(
                fd,
                level,
                option,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            let _ = cleanup_rst_guard(port);
            return Err(error);
        }
        AsyncFd::new(Fd(fd))
            .map(|inner| {
                (
                    Self {
                        inner,
                        family,
                        local,
                        rst_guard_port: port,
                    },
                    local,
                )
            })
            .inspect_err(|_| {
                let _ = cleanup_rst_guard(port);
            })
    }
    pub fn try_send(&self, packet: &[u8], destination: SocketAddr) -> io::Result<()> {
        match (self.family, destination) {
            (AddressFamily::Ipv4, SocketAddr::V4(destination)) => {
                let address = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    // Raw IP sockets ignore the port.  The UDP-backed
                    // test double uses it to route the datagram.
                    sin_port: if self.rst_guard_port == 0 {
                        destination.port().to_be()
                    } else {
                        0
                    },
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
                    // See the IPv4 branch: raw sockets ignore the port,
                    // while the UDP-backed test double does not.
                    sin6_port: if self.rst_guard_port == 0 {
                        destination.port().to_be()
                    } else {
                        0
                    },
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

    /// Builds a UDP-backed stand-in so carrier unit tests can exercise the
    /// fake-TCP session table without raw-socket privileges.  Datagrams are
    /// delivered nowhere useful; only the syscall surface is shared.
    #[cfg(test)]
    pub(crate) fn udp_backed_for_test(bind: SocketAddr) -> io::Result<(Self, SocketAddr)> {
        use std::os::fd::IntoRawFd;
        let family = AddressFamily::for_address(bind)?;
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let local = socket.local_addr()?;
        let inner = AsyncFd::new(Fd(socket.into_raw_fd()))?;
        Ok((
            Self {
                inner,
                family,
                local,
                rst_guard_port: 0,
            },
            local,
        ))
    }

    /// UDP stand-in variant with `IPV6_RECVPKTINFO` enabled so tests can
    /// exercise the ancillary-data destination lookup without raw-socket
    /// privileges.
    #[cfg(test)]
    pub(crate) fn udp_backed_v6_pktinfo_for_test(
        bind: SocketAddr,
    ) -> io::Result<(Self, SocketAddr)> {
        use std::os::fd::IntoRawFd;
        let family = AddressFamily::for_address(bind)?;
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let enabled: libc::c_int = 1;
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        let local = socket.local_addr()?;
        let inner = AsyncFd::new(Fd(socket.into_raw_fd()))?;
        Ok((
            Self {
                inner,
                family,
                local,
                rst_guard_port: 0,
            },
            local,
        ))
    }

    #[cfg(test)]
    pub(super) fn socket_mark(&self) -> io::Result<u32> {
        let mut mark = 0_u32;
        let mut length = std::mem::size_of::<u32>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                self.inner.get_ref().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mut mark as *mut u32).cast(),
                &mut length,
            )
        };
        if result == 0 {
            Ok(mark)
        } else {
            Err(io::Error::last_os_error())
        }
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
            let mut packet = vec![0_u8; 65_535];
            match ready.try_io(|fd| self.recv_into(fd.as_raw_fd(), &mut packet, 0)) {
                Ok(result) => return Poll::Ready(result.map(|()| packet)),
                Err(_) => continue,
            }
        }
    }

    /// Non-blocking drain helper for batching after a successful `poll_recv`.
    /// Returns `Ok(None)` when the socket has no more packets ready.
    pub fn try_recv(&self) -> io::Result<Option<Vec<u8>>> {
        let mut packet = vec![0_u8; 65_535];
        match self.recv_into(
            self.inner.get_ref().as_raw_fd(),
            &mut packet,
            libc::MSG_DONTWAIT,
        ) {
            Ok(()) => Ok(Some(packet)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn recv_into(&self, fd: RawFd, packet: &mut Vec<u8>, flags: libc::c_int) -> io::Result<()> {
        if self.family == AddressFamily::Ipv4 {
            let len = unsafe { libc::recv(fd, packet.as_mut_ptr().cast(), packet.len(), flags) };
            if len < 0 {
                return Err(io::Error::last_os_error());
            }
            packet.truncate(len as usize);
            return Ok(());
        }

        // Linux delivers only the TCP segment on an IPv6 raw TCP socket.
        // Reconstruct the IPv6 header expected by the fake-TCP decoder
        // from the peer address and PKTINFO.
        unsafe {
            let mut source = std::mem::zeroed::<libc::sockaddr_in6>();
            let mut iov = libc::iovec {
                iov_base: packet.as_mut_ptr().add(40).cast(),
                iov_len: packet.len() - 40,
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

            packet[0] = 0x60;
            packet[1] = 0;
            packet[2] = 0;
            packet[3] = 0;
            packet[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            packet[6] = libc::IPPROTO_TCP as u8;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.sin6_addr.s6_addr);
            packet[24..40].copy_from_slice(&destination.s6_addr);
            packet.truncate(40 + len as usize);
            Ok(())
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
        let bind = match self.family {
            AddressFamily::Ipv4 => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            AddressFamily::Ipv6 => {
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
            }
        };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(remote)?;
        let mut local = socket.local_addr()?;
        local.set_port(port);
        Ok(local)
    }
}

impl Drop for RawTcpSocket {
    fn drop(&mut self) {
        tracing::warn!(local = %self.local, port = self.rst_guard_port, "quicp raw socket dropped");
        let _ = cleanup_rst_guard(self.rst_guard_port);
    }
}

/// Suppresses only kernel-generated TCP RST packets for a fake-TCP listener.
/// When configured, packets emitted by the fake-TCP raw socket carry
/// `socket_mark` and are therefore excluded from the guard. Without a mark,
/// the guard retains the legacy behavior of dropping all matching RSTs.
fn install_rst_guard(port: u16, socket_mark: Option<u32>) -> Result<(), PlatformError> {
    let guard = rst_guard(port);
    let batch = build_rst_guard(guard.name(), port, socket_mark);
    guard.install(batch).map(drop)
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

fn cleanup_rst_guard(port: u16) -> Result<(), PlatformError> {
    rst_guard(port).delete()
}

fn rst_guard(port: u16) -> OwnedTables {
    OwnedTables::new(format!("tinect_quicp_rst_{port}"), &INET)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::linux::nft::{assert_replaces_owned_tables, batch_digest, send_nft_batch};

    #[test]
    fn rst_guard_is_an_atomically_replaced_pinned_ruleset() {
        let table = rst_guard(45681);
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

        assert_eq!(socket.socket_mark().unwrap(), 0);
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
        let (socket, local) =
            RawTcpSocket::udp_backed_v6_pktinfo_for_test("[::1]:0".parse().unwrap()).unwrap();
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
        assert_eq!(socket.socket_mark().unwrap(), 18);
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
            install_rst_guard(45678, Some(7)).unwrap();
            cleanup_rst_guard(45678).unwrap();
            install_rst_guard(45679, None).unwrap();
            cleanup_rst_guard(45679).unwrap();
            return;
        }
        // Without CAP_NET_ADMIN the kernel rejects both the install batch and
        // the cleanup.
        assert!(install_rst_guard(45678, Some(7)).is_err());
        assert!(cleanup_rst_guard(45678).is_err());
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
        let table_name = std::ffi::CString::new(rst_guard(port).name()).unwrap();
        let table = nftnl::Table::new(&table_name, nftnl::ProtoFamily::Inet);
        let chain = nftnl::Chain::new(c"output", &table);
        let mut batch = nftnl::Batch::new();
        batch.add(&table, nftnl::MsgType::Add);
        batch.add(&chain, nftnl::MsgType::Add);
        send_nft_batch(batch.finalize()).unwrap();

        install_rst_guard(port, None).unwrap();
        // A restart over a live guard replaces it as well.
        install_rst_guard(port, Some(7)).unwrap();
        cleanup_rst_guard(port).unwrap();
        // One delete removed the whole table.
        assert!(cleanup_rst_guard(port).is_err());
    }

    #[test]
    fn quicp_raw_socket_rejects_link_local_scope_ids() {
        let error = RawTcpSocket::open("[fe80::1%3]:1234".parse().unwrap(), None).unwrap_err();
        assert!(error.to_string().contains("link-local scope"));
    }
}
