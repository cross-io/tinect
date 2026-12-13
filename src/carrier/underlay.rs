//! Shared UDP underlay for Quinn and the RFC-0014 bare Physical carrier.
use super::CarrierError;
use crate::config::CarrierProtocol;
use parking_lot::Mutex;
use quinn::{AsyncUdpSocket, Endpoint, ServerConfig, UdpPoller};
use std::{
    collections::{HashMap, hash_map::Entry},
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::{Notify, mpsc};

/// Clear receive-id demultiplexer shared by every bare Physical underlay.
///
/// A duplicate registration is refused without touching the live route: it
/// is a local failure, not a reason to disconnect the established carrier.
#[derive(Debug, Default)]
pub(crate) struct ReceiveIdRoutes(Mutex<HashMap<u32, mpsc::Sender<BareDatagram>>>);

impl ReceiveIdRoutes {
    /// Per-route queue bound; datagrams beyond it are shed, never buffered.
    const QUEUE_CAPACITY: usize = 1024;

    pub(crate) fn register(&self, id: u32) -> io::Result<mpsc::Receiver<BareDatagram>> {
        if id == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero receive id",
            ));
        }
        match self.0.lock().entry(id) {
            Entry::Occupied(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "receive id already registered",
            )),
            Entry::Vacant(slot) => {
                let (sender, receiver) = mpsc::channel(Self::QUEUE_CAPACITY);
                slot.insert(sender);
                Ok(receiver)
            }
        }
    }

    pub(crate) fn unregister(&self, id: u32) {
        self.0.lock().remove(&id);
    }

    /// Routes a bare Physical packet by the clear receive id in bytes 1..5.
    /// Short packets, unregistered ids and full queues drop the packet.
    pub(crate) fn dispatch(&self, source: SocketAddr, packet: &[u8]) {
        let Some(id) = packet.get(1..5) else {
            return;
        };
        let id = u32::from_be_bytes(id.try_into().expect("four-byte receive id"));
        if let Some(sender) = self.0.lock().get(&id) {
            let _ = sender.try_send(BareDatagram {
                source,
                frame: packet.to_vec(),
            });
        }
    }
}

/// Stops a socket's single reader task once the socket is dropped, even
/// while the reader is parked in a receive that may never complete.  The
/// reader holds only a weak reference to its socket between packets.
#[derive(Debug, Default)]
pub(crate) struct ReaderShutdown(Arc<Notify>);

impl ReaderShutdown {
    /// Resolves once the owner has been dropped.
    pub(crate) fn signal(&self) -> impl Future<Output = ()> + Send + 'static {
        let notify = self.0.clone();
        async move { notify.notified().await }
    }
}

impl Drop for ReaderShutdown {
    fn drop(&mut self) {
        // `notify_waiters` loses the notification when the reader task has
        // been spawned but has not polled its signal yet.  That race is
        // common for a failed outbound attempt, and would leave the reader
        // holding the socket forever.  There is exactly one reader, so
        // retain a permit until it observes the shutdown with `notify_one`.
        self.0.notify_one();
    }
}

/// Quinn and bare Physical consume the same socket. A packet with QUIC's
/// fixed bit is returned to Quinn; a registered RFC-0015 form is routed by
/// its clear receive-id and never reaches Quinn.
#[derive(Debug)]
pub struct MixedUdpSocket {
    io: Arc<tokio::net::UdpSocket>,
    pub(super) receive_ids: ReceiveIdRoutes,
    quic_packets: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    shutdown: ReaderShutdown,
}

impl MixedUdpSocket {
    fn new(socket: std::net::UdpSocket) -> io::Result<Arc<Self>> {
        socket.set_nonblocking(true)?;
        let io = Arc::new(tokio::net::UdpSocket::from_std(socket)?);
        let (quic_sender, quic_packets) = mpsc::channel(1024);
        let mixed = Arc::new(Self {
            io: io.clone(),
            receive_ids: ReceiveIdRoutes::default(),
            quic_packets: Mutex::new(quic_packets),
            shutdown: ReaderShutdown::default(),
        });
        // Keep the demultiplexer task from keeping the socket alive after the
        // endpoint and all carrier handles have been dropped.
        let reader = Arc::downgrade(&mixed);
        let reader_io = io.clone();
        let shutdown = mixed.shutdown.signal();
        tokio::runtime::Handle::try_current()
            .map_err(|_| io::Error::other("mixed UDP socket requires a Tokio runtime"))?
            .spawn(async move {
                tokio::pin!(shutdown);
                let mut packet = vec![0u8; 65_535];
                loop {
                    let received = tokio::select! {
                        result = reader_io.recv_from(&mut packet) => result,
                        () = &mut shutdown => break,
                    };
                    let Ok((len, source)) = received else {
                        break;
                    };
                    let Some(reader) = reader.upgrade() else {
                        break;
                    };
                    match classify_inbound_packet(&packet[..len]) {
                        InboundPacketKind::Quic => {
                            // Never let an unauthenticated QUIC flood stop the
                            // reader from servicing bare Physical packets.
                            let _ = quic_sender.try_send((source, packet[..len].to_vec()));
                        }
                        InboundPacketKind::BarePhysical => {
                            reader.receive_ids.dispatch(source, &packet[..len])
                        }
                        InboundPacketKind::Drop => {}
                    }
                }
            });
        Ok(mixed)
    }

    pub(crate) fn send_bare(&self, remote: SocketAddr, frame: &[u8]) -> io::Result<usize> {
        self.io.try_send_to(frame, remote)
    }
}

#[derive(Debug)]
struct MixedUdpPoller(Arc<MixedUdpSocket>);
impl UdpPoller for MixedUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for MixedUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MixedUdpPoller(self))
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if transmit.segment_size.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP segmentation is unsupported by mixed carrier",
            ));
        }
        self.io
            .try_send_to(transmit.contents, transmit.destination)
            .map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut packets = self.quic_packets.lock();
        match Pin::new(&mut *packets).poll_recv(cx) {
            Poll::Ready(Some((source, packet))) => {
                let len = packet.len();
                if bufs[0].len() < len {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "QUIC datagram exceeds receive buffer",
                    )));
                }
                bufs[0][..len].copy_from_slice(&packet);
                meta[0] = quinn::udp::RecvMeta {
                    addr: source,
                    len,
                    stride: len,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "mixed UDP reader stopped",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }
    fn may_fragment(&self) -> bool {
        true
    }
}

/// Socket options of a carrier underlay. Deliberately not `Debug`: it holds
/// the fake-TCP reset authenticator.
#[derive(Clone, Default)]
pub struct UnderlayOptions {
    /// Linux `SO_MARK` applied to the carrier socket.
    pub fwmark: Option<u32>,
    /// macOS interface the UDP carrier socket is bound to.
    pub interface: Option<String>,
    /// Authenticator for fake-TCP resets; `None` disables authenticated resets.
    pub fake_tcp_reset_key: Option<Vec<u8>>,
}

/// Build a Quinn endpoint on the selected underlay together with the shared
/// socket that carries bare Physical frames beside it.
pub(super) fn open_endpoint(
    protocol: CarrierProtocol,
    bind: SocketAddr,
    server: ServerConfig,
    options: &UnderlayOptions,
) -> Result<(Endpoint, Arc<BareEndpoint>), CarrierError> {
    match protocol {
        CarrierProtocol::Quic | CarrierProtocol::QuicFull => {
            open_udp(bind, server, options.fwmark, options.interface.as_deref())
        }
        CarrierProtocol::QuicFakeTcp | CarrierProtocol::QuicFullFakeTcp => open_quicp(
            bind,
            server,
            options.fwmark,
            options.fake_tcp_reset_key.as_deref(),
        ),
    }
}

fn open_udp(
    bind: SocketAddr,
    server: ServerConfig,
    fwmark: Option<u32>,
    carrier_interface: Option<&str>,
) -> Result<(Endpoint, Arc<BareEndpoint>), CarrierError> {
    let socket =
        std::net::UdpSocket::bind(bind).map_err(|e| CarrierError::Certificate(e.to_string()))?;
    set_path_mtu_discovery(&socket).map_err(|e| CarrierError::Certificate(e.to_string()))?;
    if let Some(mark) = fwmark {
        crate::platform::set_socket_mark(&socket, mark)
            .map_err(|error| CarrierError::Protocol(error.to_string()))?;
    }
    if let Some(interface) = carrier_interface {
        crate::platform::bind_socket_interface(&socket, interface)
            .map_err(|error| CarrierError::Protocol(error.to_string()))?;
    }
    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config
        .grease_quic_bit(false)
        .supported_versions(vec![1]);
    let mixed =
        MixedUdpSocket::new(socket).map_err(|e| CarrierError::Certificate(e.to_string()))?;
    let endpoint = Endpoint::new_with_abstract_socket(
        endpoint_config,
        Some(server),
        mixed.clone(),
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| CarrierError::Certificate(e.to_string()))?;
    Ok((
        endpoint,
        Arc::new(BareEndpoint {
            inner: BareEndpointInner::Udp(mixed),
        }),
    ))
}

#[cfg(target_os = "linux")]
fn set_path_mtu_discovery(socket: &std::net::UdpSocket) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // IPv6 routers never fragment packets. Linux therefore already applies
    // the required path-MTU behaviour to IPv6 UDP sockets, and some network
    // namespaces reject an explicit IPV6_MTU_DISCOVER update with
    // EADDRNOTAVAIL even though ordinary IPv6 UDP is usable. IPv4 needs the
    // explicit DF policy because otherwise oversized probes may fragment.
    if socket.local_addr()?.is_ipv6() {
        return Ok(());
    }
    let value = libc::IP_PMTUDISC_DO;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn set_path_mtu_discovery(_socket: &std::net::UdpSocket) -> io::Result<()> {
    Ok(())
}

fn open_quicp(
    bind: SocketAddr,
    server: ServerConfig,
    fwmark: Option<u32>,
    reset_key: Option<&[u8]>,
) -> Result<(Endpoint, Arc<BareEndpoint>), CarrierError> {
    #[cfg(target_os = "linux")]
    {
        let socket = super::quicp::QuicpSocket::new(bind, fwmark, reset_key)?;
        let mut endpoint_config = quinn::EndpointConfig::default();
        endpoint_config
            .grease_quic_bit(false)
            .supported_versions(vec![1]);
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(server),
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|error| CarrierError::Protocol(error.to_string()))?;
        Ok((
            endpoint,
            Arc::new(BareEndpoint {
                inner: BareEndpointInner::FakeTcp(socket),
            }),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (bind, server, fwmark, reset_key);
        Err(CarrierError::Protocol(
            "fake-TCP is supported only on Linux".into(),
        ))
    }
}

#[derive(Debug)]
pub(crate) struct BareDatagram {
    pub(crate) source: SocketAddr,
    pub(crate) frame: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct BareEndpoint {
    inner: BareEndpointInner,
}
#[derive(Debug, Clone)]
enum BareEndpointInner {
    Udp(Arc<MixedUdpSocket>),
    #[cfg(target_os = "linux")]
    FakeTcp(Arc<super::quicp::QuicpSocket>),
}
impl BareEndpoint {
    pub(super) fn receive_ids(&self) -> &ReceiveIdRoutes {
        match &self.inner {
            BareEndpointInner::Udp(socket) => &socket.receive_ids,
            #[cfg(target_os = "linux")]
            BareEndpointInner::FakeTcp(socket) => &socket.receive_ids,
        }
    }
    pub(super) fn register_receive_id(
        &self,
        id: u32,
    ) -> Result<mpsc::Receiver<BareDatagram>, CarrierError> {
        self.receive_ids()
            .register(id)
            .map_err(|error| CarrierError::Protocol(error.to_string()))
    }
    pub(super) fn unregister_receive_id(&self, id: u32) {
        self.receive_ids().unregister(id);
    }
    pub(super) fn send(&self, remote: SocketAddr, frame: &[u8]) -> Result<usize, BareSendError> {
        match &self.inner {
            BareEndpointInner::Udp(socket) => socket.send_bare(remote, frame),
            #[cfg(target_os = "linux")]
            BareEndpointInner::FakeTcp(socket) => socket.send_bare(remote, frame),
        }
        .map_err(BareSendError::from)
    }
}

/// Why the shared socket refused a bare datagram, classified once at the
/// socket boundary.
#[derive(Debug)]
pub(super) enum BareSendError {
    /// The datagram exceeds what the local path accepts (`EMSGSIZE`).
    Oversize,
    /// The socket cannot take the datagram now; a later send may succeed.
    Backpressure,
    Io(io::Error),
}

impl From<io::Error> for BareSendError {
    fn from(error: io::Error) -> Self {
        match error.raw_os_error() {
            Some(libc::EMSGSIZE) => Self::Oversize,
            Some(errno)
                if errno == libc::EAGAIN
                    || errno == libc::EWOULDBLOCK
                    || errno == libc::ENOBUFS =>
            {
                Self::Backpressure
            }
            // Tokio reports an unready nonblocking socket without an errno.
            None if error.kind() == io::ErrorKind::WouldBlock => Self::Backpressure,
            _ => Self::Io(error),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundPacketKind {
    Quic,
    BarePhysical,
    Drop,
}

/// RFC-0014's deterministic first-byte demultiplexer. Quinn never sees a
/// packet with a clear fixed bit, and malformed/non-registered forms are
/// dropped before they can cause a per-link AEAD attempt.
pub(crate) fn classify_inbound_packet(packet: &[u8]) -> InboundPacketKind {
    let Some(&first) = packet.first() else {
        return InboundPacketKind::Drop;
    };
    if first & 0x40 != 0 {
        return InboundPacketKind::Quic;
    }
    if first & 0xC0 != 0
        || !(crate::physical::FORM_FORWARD..=crate::physical::FORM_FEC_REPAIR).contains(&first)
    {
        return InboundPacketKind::Drop;
    }
    if packet.len() < 1 + 4 + 8 + 16 {
        return InboundPacketKind::Drop;
    }
    if packet[1..5] == [0, 0, 0, 0] {
        return InboundPacketKind::Drop;
    }
    InboundPacketKind::BarePhysical
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    use super::set_path_mtu_discovery;
    use super::{
        BareSendError, CarrierError, InboundPacketKind, MixedUdpSocket, ReceiveIdRoutes,
        UnderlayOptions, classify_inbound_packet, open_endpoint,
    };
    use crate::{
        config::CarrierProtocol,
        physical::{FORM_FORWARD, FORM_KEEPALIVE},
        test_support::loopback_endpoint,
    };
    use quinn::AsyncUdpSocket;
    use std::{
        io::{self, IoSliceMut},
        net::UdpSocket,
        task::{Context, Poll, Waker},
        time::Duration,
    };

    fn test_server_config() -> quinn::ServerConfig {
        super::super::endpoint::install_crypto_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["tinect".into()]).unwrap();
        let chain = vec![cert.cert.der().clone()];
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        quinn::ServerConfig::with_single_cert(chain, key).unwrap()
    }

    #[tokio::test]
    async fn dropping_before_reader_poll_releases_udp_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mixed = MixedUdpSocket::new(socket).unwrap();

        // Do not yield before dropping: this exercises the race where the
        // reader task has not polled its shutdown future yet.
        drop(mixed);

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            if UdpSocket::bind(address).is_ok() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline);
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn duplicate_receive_id_keeps_the_existing_route_alive() {
        let routes = ReceiveIdRoutes::default();
        let mut receiver = routes.register(7).unwrap();

        let error = routes.register(7).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);

        routes.dispatch(
            "127.0.0.1:9000".parse().unwrap(),
            &[FORM_FORWARD, 0, 0, 0, 7, 1],
        );
        let delivered = receiver
            .try_recv()
            .expect("original route must remain registered and open");
        assert_eq!(delivered.frame, vec![FORM_FORWARD, 0, 0, 0, 7, 1]);
    }

    #[test]
    fn receive_id_routes_reject_zero_and_drop_short_or_unrouted_packets() {
        let routes = ReceiveIdRoutes::default();
        assert_eq!(
            routes.register(0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        routes.unregister(91);
        let mut receiver = routes.register(91).unwrap();
        let source = "127.0.0.1:9000".parse().unwrap();
        routes.dispatch(source, &[]);
        routes.dispatch(source, &[FORM_FORWARD, 0, 0, 0]);
        routes.dispatch(source, &[FORM_FORWARD, 0, 0, 0, 92]);
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn underlay_handles_send_and_empty_datagrams() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mixed = MixedUdpSocket::new(socket).unwrap();

        assert_eq!(mixed.local_addr().unwrap(), address);
        assert!(mixed.may_fragment());

        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let transmit = quinn::udp::Transmit {
            destination: peer.local_addr().unwrap(),
            ecn: None,
            contents: b"underlay",
            segment_size: None,
            src_ip: None,
        };
        loop {
            match mixed.try_send(&transmit) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::task::yield_now().await
                }
                Err(error) => panic!("unexpected send error: {error}"),
            }
        }
        let mut received = [0; 32];
        let (len, source) = peer.recv_from(&mut received).unwrap();
        assert_eq!(&received[..len], b"underlay");
        assert_eq!(source, address);

        let segmented = quinn::udp::Transmit {
            segment_size: Some(4),
            ..transmit
        };
        assert_eq!(
            mixed.try_send(&segmented).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let sent = loop {
            match mixed.send_bare(peer.local_addr().unwrap(), b"bare") {
                Ok(sent) => break sent,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::task::yield_now().await
                }
                Err(error) => panic!("unexpected bare send error: {error}"),
            }
        };
        assert_eq!(sent, 4);
        let (len, _) = peer.recv_from(&mut received).unwrap();
        assert_eq!(&received[..len], b"bare");

        let mut empty_bufs = [];
        let mut empty_meta = [];
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            mixed.poll_recv(&mut cx, &mut empty_bufs, &mut empty_meta),
            Poll::Ready(Ok(0))
        ));
    }

    #[tokio::test]
    async fn poll_recv_delivers_quic_packets_and_reports_small_buffers() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mixed = MixedUdpSocket::new(socket).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(&[0x40, 1, 2, 3], address).unwrap();

        let mut packet = [0; 16];
        let mut bufs = [IoSliceMut::new(&mut packet)];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let mut cx = Context::from_waker(Waker::noop());
        let received = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match mixed.poll_recv(&mut cx, &mut bufs, &mut meta) {
                    Poll::Ready(result) => break result,
                    Poll::Pending => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("QUIC packet should reach the abstract socket")
        .unwrap();
        assert_eq!(received, 1);
        assert_eq!(&packet[..meta[0].len], &[0x40, 1, 2, 3]);
        assert_eq!(meta[0].addr, peer.local_addr().unwrap());

        peer.send_to(&[0x40, 5, 6, 7], address).unwrap();
        let mut small_packet = [0; 2];
        let mut small_bufs = [IoSliceMut::new(&mut small_packet)];
        let mut small_meta = [quinn::udp::RecvMeta::default()];
        let error = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match mixed.poll_recv(&mut cx, &mut small_bufs, &mut small_meta) {
                    Poll::Ready(result) => break result,
                    Poll::Pending => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("small-buffer result should be available")
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn poll_recv_reports_reader_shutdown() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mixed = MixedUdpSocket::new(socket).unwrap();
        mixed.quic_packets.lock().close();
        let mut packet = [0; 8];
        let mut bufs = [IoSliceMut::new(&mut packet)];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let mut cx = Context::from_waker(Waker::noop());
        let error = match mixed.poll_recv(&mut cx, &mut bufs, &mut meta) {
            Poll::Ready(Err(error)) => error,
            result => panic!("expected closed queue, got {result:?}"),
        };
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn path_mtu_discovery_is_enabled_for_ipv4_and_left_implicit_for_ipv6() {
        let ipv4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_path_mtu_discovery(&ipv4).unwrap();
        let ipv6 = UdpSocket::bind("[::1]:0").unwrap();
        set_path_mtu_discovery(&ipv6).unwrap();
    }

    #[tokio::test]
    async fn reader_ignores_dropped_packets_and_keeps_running() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mixed = MixedUdpSocket::new(socket).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();

        // 0x07 is above FORM_FEC_REPAIR and lacks the QUIC fixed bit: Drop.
        peer.send_to(&[0x07, 1, 2, 3], address).unwrap();
        // A bare form with a zero receive id is dropped as well.
        let mut zero_id = vec![FORM_FORWARD, 0, 0, 0, 0];
        zero_id.resize(29, 0);
        peer.send_to(&zero_id, address).unwrap();

        // The reader must survive both drops and still deliver QUIC packets.
        peer.send_to(&[0x40, 9, 9, 9], address).unwrap();
        let mut packet = [0; 16];
        let mut bufs = [IoSliceMut::new(&mut packet)];
        let mut meta = [quinn::udp::RecvMeta::default()];
        let mut cx = Context::from_waker(Waker::noop());
        let received = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match mixed.poll_recv(&mut cx, &mut bufs, &mut meta) {
                    Poll::Ready(result) => break result,
                    Poll::Pending => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("reader must survive dropped packets")
        .unwrap();
        assert_eq!(received, 1);
        assert_eq!(&packet[..meta[0].len], &[0x40, 9, 9, 9]);
    }

    #[test]
    fn dispatch_drops_datagrams_when_the_route_queue_is_full() {
        let routes = ReceiveIdRoutes::default();
        let mut receiver = routes.register(3).unwrap();

        // The route queue holds 1024 datagrams; anything beyond is dropped.
        for sequence in 0..1100u32 {
            let mut frame = vec![FORM_FORWARD, 0, 0, 0, 3];
            frame.extend_from_slice(&sequence.to_be_bytes());
            routes.dispatch("127.0.0.1:9000".parse().unwrap(), &frame);
        }
        for sequence in 0..1024u32 {
            let delivered = receiver.try_recv().expect("queued datagram");
            assert_eq!(delivered.frame[5..], sequence.to_be_bytes());
        }
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn unregistered_receive_id_can_be_registered_again() {
        let routes = ReceiveIdRoutes::default();
        let receiver = routes.register(5).unwrap();
        routes.unregister(5);
        drop(receiver);

        let mut receiver = routes.register(5).unwrap();
        routes.dispatch(
            "127.0.0.1:9000".parse().unwrap(),
            &[FORM_FORWARD, 0, 0, 0, 5, 42],
        );
        let delivered = receiver
            .try_recv()
            .expect("re-registered route must accept datagrams");
        assert_eq!(delivered.frame, vec![FORM_FORWARD, 0, 0, 0, 5, 42]);
    }

    #[tokio::test]
    async fn io_poller_reports_a_writable_udp_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mixed = MixedUdpSocket::new(socket).unwrap();
        let mut poller = mixed.create_io_poller();
        let mut cx = Context::from_waker(Waker::noop());
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                match poller.as_mut().poll_writable(&mut cx) {
                    Poll::Ready(result) => break result,
                    Poll::Pending => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("UDP socket should become writable")
        .unwrap();
    }

    #[tokio::test]
    async fn poll_recv_returns_zero_when_meta_is_empty() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mixed = MixedUdpSocket::new(socket).unwrap();
        let mut packet = [0; 8];
        let mut bufs = [IoSliceMut::new(&mut packet)];
        let mut empty_meta = [];
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            mixed.poll_recv(&mut cx, &mut bufs, &mut empty_meta),
            Poll::Ready(Ok(0))
        ));
    }

    #[tokio::test]
    async fn open_endpoint_binds_quic_on_the_shared_socket() {
        for protocol in [CarrierProtocol::Quic, CarrierProtocol::QuicFull] {
            let (endpoint, bare) = open_endpoint(
                protocol,
                "127.0.0.1:0".parse().unwrap(),
                test_server_config(),
                &UnderlayOptions::default(),
            )
            .expect("QUIC underlay should open on loopback");
            assert!(endpoint.local_addr().unwrap().is_ipv4());
            let receiver = bare.register_receive_id(11).unwrap();
            bare.unregister_receive_id(11);
            drop(receiver);
            endpoint.close(0u32.into(), b"");
        }
    }

    #[tokio::test]
    async fn open_endpoint_reports_bind_conflicts() {
        let blocker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let error = open_endpoint(
            CarrierProtocol::Quic,
            blocker.local_addr().unwrap(),
            test_server_config(),
            &UnderlayOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(error, CarrierError::Certificate(_)));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn fake_tcp_endpoint_uses_the_linux_quicp_underlay() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let (endpoint, bare) = open_endpoint(
            CarrierProtocol::QuicFakeTcp,
            "127.0.0.1:0".parse().unwrap(),
            test_server_config(),
            &UnderlayOptions {
                fake_tcp_reset_key: Some(b"underlay-test-reset".to_vec()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(endpoint.local_addr().unwrap().is_ipv4());
        let _receiver = bare.register_receive_id(77).unwrap();
        bare.unregister_receive_id(77);
        let _ = bare.send("127.0.0.1:9".parse().unwrap(), &[1, 2, 3, 4, 5]);
        endpoint.close(0u32.into(), b"test complete");
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn open_endpoint_rejects_fwmark_outside_linux() {
        let error = open_endpoint(
            CarrierProtocol::Quic,
            "127.0.0.1:0".parse().unwrap(),
            test_server_config(),
            &UnderlayOptions {
                fwmark: Some(17),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(error, CarrierError::Protocol(_)));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn open_endpoint_rejects_unknown_carrier_interface() {
        let error = open_endpoint(
            CarrierProtocol::Quic,
            "127.0.0.1:0".parse().unwrap(),
            test_server_config(),
            &UnderlayOptions {
                interface: Some("tinect-nonexistent0".into()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(error, CarrierError::Protocol(_)));
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn fake_tcp_protocols_are_rejected_outside_linux() {
        for protocol in [
            CarrierProtocol::QuicFakeTcp,
            CarrierProtocol::QuicFullFakeTcp,
        ] {
            let error = open_endpoint(
                protocol,
                "127.0.0.1:0".parse().unwrap(),
                test_server_config(),
                &UnderlayOptions::default(),
            )
            .unwrap_err();
            assert!(matches!(error, CarrierError::Protocol(_)));
        }
    }

    #[tokio::test]
    async fn bare_endpoint_register_send_and_unregister_paths() {
        let endpoint = loopback_endpoint(CarrierProtocol::Quic);
        let bare = endpoint.bare();
        let _receiver = bare.register_receive_id(77).unwrap();
        // A duplicate registration fails without replacing the active route.
        assert!(matches!(
            bare.register_receive_id(77),
            Err(CarrierError::Protocol(message)) if message.contains("already registered")
        ));
        assert!(matches!(
            bare.register_receive_id(0),
            Err(CarrierError::Protocol(message)) if message.contains("zero receive id")
        ));
        bare.unregister_receive_id(77);
        let _receiver = bare.register_receive_id(77).unwrap();

        // The shared socket is nonblocking: a send can transiently report
        // WouldBlock (without an OS errno) before it is writable. Retry
        // briefly and also exercise that errno-less mapping.
        let mut sent = None;
        for _ in 0..100 {
            match bare.send("127.0.0.1:9".parse().unwrap(), &[1, 2, 3, 4, 5]) {
                Ok(bytes) => {
                    sent = Some(bytes);
                    break;
                }
                Err(BareSendError::Backpressure) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("unexpected bare send error: {error:?}"),
            }
        }
        assert_eq!(sent, Some(5));
        // An IPv6 destination on an IPv4 socket fails with the raw errno.
        assert!(matches!(
            bare.send("[::1]:9".parse().unwrap(), &[1, 2, 3, 4, 5]),
            Err(BareSendError::Io(error)) if error.raw_os_error().is_some()
        ));
    }

    #[test]
    fn bare_send_errors_separate_oversize_backpressure_and_io() {
        let classify = |error: io::Error| BareSendError::from(error);
        assert!(matches!(
            classify(io::Error::from_raw_os_error(libc::EMSGSIZE)),
            BareSendError::Oversize
        ));
        for errno in [libc::EAGAIN, libc::EWOULDBLOCK, libc::ENOBUFS] {
            assert!(matches!(
                classify(io::Error::from_raw_os_error(errno)),
                BareSendError::Backpressure
            ));
        }
        assert!(matches!(
            classify(io::ErrorKind::WouldBlock.into()),
            BareSendError::Backpressure
        ));
        assert!(matches!(
            classify(io::Error::from_raw_os_error(libc::EIO)),
            BareSendError::Io(_)
        ));
        assert!(matches!(
            classify(io::Error::other("fake TCP error")),
            BareSendError::Io(_)
        ));
    }

    #[test]
    fn demux_requires_fixed_bit_or_registered_bare_form() {
        assert_eq!(classify_inbound_packet(&[]), InboundPacketKind::Drop);
        assert_eq!(classify_inbound_packet(&[0x40]), InboundPacketKind::Quic);
        assert_eq!(
            classify_inbound_packet(&[
                FORM_FORWARD,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ]),
            InboundPacketKind::Drop
        );
        let mut bare = vec![FORM_FORWARD, 0, 0, 0, 1];
        bare.extend_from_slice(&[0; 8 + 16]);
        assert_eq!(
            classify_inbound_packet(&bare),
            InboundPacketKind::BarePhysical
        );
        // RFC-0016's authenticated Physical keepalive keeps bare Links alive
        // while topology itself moves to reliable control streams.
        bare[0] = FORM_KEEPALIVE;
        assert_eq!(
            classify_inbound_packet(&bare),
            InboundPacketKind::BarePhysical
        );
        bare[0] = 0x07;
        assert_eq!(classify_inbound_packet(&bare), InboundPacketKind::Drop);
        bare[0] = FORM_FORWARD;
        bare[1..5].fill(0);
        assert_eq!(classify_inbound_packet(&bare), InboundPacketKind::Drop);
        bare[1..5].copy_from_slice(&1_u32.to_be_bytes());
        bare.truncate(5);
        assert_eq!(classify_inbound_packet(&bare), InboundPacketKind::Drop);
    }
}
