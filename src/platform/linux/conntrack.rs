//! The ctnetlink worker behind [`DirectConntrack`](crate::platform::DirectConntrack).

use super::netlink::{NetfilterSocket, Reply, find_attribute, invalid};
use crate::platform::{
    PlatformError,
    conntrack::{ConntrackTuple, IPPROTO_ICMPV6, TransportTuple},
};
use parking_lot::Mutex;
use std::convert::Infallible;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const WORK_QUEUE_CAPACITY: usize = 1024;

enum WorkerRequest {
    Delete {
        tuple: ConntrackTuple,
        zone: u16,
        response: oneshot::Sender<Result<(), PlatformError>>,
    },
}

struct Worker {
    sender: Mutex<Option<mpsc::Sender<WorkerRequest>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.sender.get_mut().take();
        if let Some(thread) = self.thread.get_mut().take() {
            let _ = thread.join();
        }
    }
}

/// A bounded, single-socket ctnetlink worker thread. Dropping the last clone
/// closes its queue, flushes the zone, and joins the thread.
#[derive(Clone)]
pub struct ConntrackWorker(Arc<Worker>);

impl ConntrackWorker {
    pub fn start(zone: u16) -> Result<Self, PlatformError> {
        let (sender, mut receiver) = mpsc::channel(WORK_QUEUE_CAPACITY);
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("tinect-ctnetlink".into())
            .spawn(move || {
                let mut socket = match ConntrackSocket::open() {
                    Ok(socket) => socket,
                    Err(error) => {
                        let _ = started_tx.send(Err(error));
                        return;
                    }
                };
                if let Err(error) = socket.flush_zone(zone) {
                    let _ = started_tx.send(Err(error));
                    return;
                }
                if started_tx.send(Ok(())).is_err() {
                    return;
                }
                while let Some(request) = receiver.blocking_recv() {
                    match request {
                        WorkerRequest::Delete {
                            tuple,
                            zone,
                            response,
                        } => {
                            let _ = response.send(socket.delete_tuple(&tuple, zone));
                        }
                    }
                }
                if let Err(error) = socket.flush_zone(zone) {
                    tracing::warn!(%zone, %error, "failed to flush direct fallback conntrack zone during shutdown");
                }
            })
            .map_err(|error| {
                PlatformError::Command(format!("starting ctnetlink worker: {error}"))
            })?;
        started_rx.recv().map_err(|_| {
            PlatformError::Command("ctnetlink worker stopped during startup".into())
        })??;
        Ok(Self(Arc::new(Worker {
            sender: Mutex::new(Some(sender)),
            thread: Mutex::new(Some(thread)),
        })))
    }

    pub async fn delete(&self, tuple: ConntrackTuple, zone: u16) -> Result<(), PlatformError> {
        let sender = self
            .0
            .sender
            .lock()
            .as_ref()
            .cloned()
            .ok_or_else(|| PlatformError::Command("ctnetlink worker stopped".into()))?;
        let (response, result) = oneshot::channel();
        sender
            .send(WorkerRequest::Delete {
                tuple,
                zone,
                response,
            })
            .await
            .map_err(|_| PlatformError::Command("ctnetlink worker stopped".into()))?;
        result
            .await
            .map_err(|_| PlatformError::Command("ctnetlink worker stopped".into()))?
    }
}

const NLA_F_NESTED: u16 = 1 << 15;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_ID: u16 = 12;
const CTA_ZONE: u16 = 18;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMP_TYPE: u16 = 5;
const CTA_PROTO_ICMP_CODE: u16 = 6;
const CTA_PROTO_ICMPV6_ID: u16 = 7;
const CTA_PROTO_ICMPV6_TYPE: u16 = 8;
const CTA_PROTO_ICMPV6_CODE: u16 = 9;

struct ConntrackSocket(NetfilterSocket);

impl ConntrackSocket {
    fn open() -> Result<Self, PlatformError> {
        let socket = NetfilterSocket::open().map_err(conntrack_error)?;
        socket
            .set_receive_timeout(Duration::from_secs(5))
            .map_err(conntrack_error)?;
        Ok(Self(socket))
    }

    fn delete_tuple(&mut self, tuple: &ConntrackTuple, zone: u16) -> Result<(), PlatformError> {
        for direction in [CTA_TUPLE_ORIG, CTA_TUPLE_REPLY] {
            let attributes = encode_lookup_attributes(tuple, direction, zone, None);
            let Some(id) = self.request_id(tuple.family(), attributes)? else {
                continue;
            };
            let attributes = encode_lookup_attributes(tuple, direction, zone, Some(id));
            match self.request(IPCTNL_MSG_CT_DELETE, tuple.family(), attributes)? {
                0 => return Ok(()),
                libc::ENOENT => continue,
                errno => return Err(errno_error("deleting conntrack entry", errno)),
            }
        }
        // No entry is a successful idempotent cleanup.  The first packet can
        // legitimately be untracked by an operator rule or expire meanwhile.
        Ok(())
    }

    fn flush_zone(&mut self, zone: u16) -> Result<(), PlatformError> {
        let mut attributes = Vec::new();
        push_attr(&mut attributes, CTA_ZONE, &zone.to_be_bytes());
        match self.request(IPCTNL_MSG_CT_DELETE, libc::AF_UNSPEC as u8, attributes)? {
            0 | libc::ENOENT => Ok(()),
            errno => Err(errno_error("flushing conntrack zone", errno)),
        }
    }

    /// The id of the entry the lookup `attributes` match, if there is one.
    fn request_id(
        &mut self,
        family: u8,
        attributes: Vec<u8>,
    ) -> Result<Option<u32>, PlatformError> {
        let request = encode_request(
            IPCTNL_MSG_CT_GET,
            family,
            self.0.next_sequence(),
            attributes,
        );
        let mut id = None;
        let reply = self
            .0
            .exchange(&request, |message| {
                if let Some(found) = find_attribute(message.attributes()?, CTA_ID)? {
                    let found = found
                        .try_into()
                        .map_err(|_| invalid("conntrack CTA_ID has invalid length"))?;
                    id = Some(u32::from_be_bytes(found));
                }
                Ok(ControlFlow::<Infallible>::Continue(()))
            })
            .map_err(conntrack_error)?;
        match reply {
            Reply::Ended(0) => Ok(id),
            Reply::Ended(libc::ENOENT) => Ok(None),
            Reply::Ended(errno) => Err(errno_error("querying conntrack entry", errno)),
        }
    }

    /// Sends a request and returns the errno the kernel acknowledges it
    /// with; zero is success.
    fn request(
        &mut self,
        operation: u16,
        family: u8,
        attributes: Vec<u8>,
    ) -> Result<i32, PlatformError> {
        let request = encode_request(operation, family, self.0.next_sequence(), attributes);
        let reply = self
            .0
            .exchange(&request, |_| Ok(ControlFlow::<Infallible>::Continue(())))
            .map_err(conntrack_error)?;
        let Reply::Ended(errno) = reply;
        Ok(errno)
    }
}

impl ConntrackTuple {
    fn family(&self) -> u8 {
        match self.source {
            IpAddr::V4(_) => libc::AF_INET as u8,
            IpAddr::V6(_) => libc::AF_INET6 as u8,
        }
    }
}

fn conntrack_error(error: impl std::fmt::Display) -> PlatformError {
    PlatformError::Command(format!("ctnetlink: {error}"))
}

fn errno_error(operation: &str, errno: i32) -> PlatformError {
    PlatformError::Command(format!("{operation} failed with errno {errno}"))
}

fn encode_lookup_attributes(
    tuple: &ConntrackTuple,
    direction: u16,
    zone: u16,
    id: Option<u32>,
) -> Vec<u8> {
    let mut attributes = Vec::new();
    let mut tuple_attributes = Vec::new();
    let mut ip = Vec::new();
    match (tuple.source, tuple.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            push_attr(&mut ip, CTA_IP_V4_SRC, &source.octets());
            push_attr(&mut ip, CTA_IP_V4_DST, &destination.octets());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            push_attr(&mut ip, CTA_IP_V6_SRC, &source.octets());
            push_attr(&mut ip, CTA_IP_V6_DST, &destination.octets());
        }
        _ => unreachable!("conntrack tuple address families match"),
    }
    push_nested(&mut tuple_attributes, CTA_TUPLE_IP, &ip);

    let mut protocol = Vec::new();
    push_attr(&mut protocol, CTA_PROTO_NUM, &[tuple.protocol]);
    match tuple.transport {
        TransportTuple::Ports {
            source,
            destination,
        } => {
            push_attr(&mut protocol, CTA_PROTO_SRC_PORT, &source.to_be_bytes());
            push_attr(
                &mut protocol,
                CTA_PROTO_DST_PORT,
                &destination.to_be_bytes(),
            );
        }
        TransportTuple::Icmp { id, kind, code } => {
            let (id_attr, type_attr, code_attr) = if tuple.protocol == IPPROTO_ICMPV6 {
                (
                    CTA_PROTO_ICMPV6_ID,
                    CTA_PROTO_ICMPV6_TYPE,
                    CTA_PROTO_ICMPV6_CODE,
                )
            } else {
                (CTA_PROTO_ICMP_ID, CTA_PROTO_ICMP_TYPE, CTA_PROTO_ICMP_CODE)
            };
            push_attr(&mut protocol, id_attr, &id.to_be_bytes());
            push_attr(&mut protocol, type_attr, &[kind]);
            push_attr(&mut protocol, code_attr, &[code]);
        }
        TransportTuple::None => {}
    }
    push_nested(&mut tuple_attributes, CTA_TUPLE_PROTO, &protocol);
    push_nested(&mut attributes, direction, &tuple_attributes);
    if zone != 0 {
        push_attr(&mut attributes, CTA_ZONE, &zone.to_be_bytes());
    }
    if let Some(id) = id {
        push_attr(&mut attributes, CTA_ID, &id.to_be_bytes());
    }
    attributes
}

fn encode_request(operation: u16, family: u8, sequence: u32, attributes: Vec<u8>) -> Vec<u8> {
    let length = 16 + 4 + attributes.len();
    let mut message = Vec::with_capacity(length);
    message.extend_from_slice(&(length as u32).to_ne_bytes());
    message.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | operation).to_ne_bytes());
    message.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&0_u32.to_ne_bytes());
    message.push(family);
    message.push(0); // NFNETLINK_V0
    message.extend_from_slice(&0_u16.to_be_bytes());
    message.extend_from_slice(&attributes);
    message
}

fn push_nested(target: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    push_attr(target, kind | NLA_F_NESTED, payload);
}

fn push_attr(target: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let length = 4 + payload.len();
    target.extend_from_slice(&(length as u16).to_ne_bytes());
    target.extend_from_slice(&kind.to_ne_bytes());
    target.extend_from_slice(payload);
    target.resize(target.len() + (4 - length % 4) % 4, 0);
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{
        ConntrackFlowKey, DirectConntrack,
        conntrack::{IPPROTO_ICMP, IPPROTO_UDP, tests::ipv4_udp_packet},
    };

    #[test]
    fn encodes_nested_tuple_zone_and_id() {
        let tuple = ConntrackTuple::parse(&ipv4_udp_packet()).unwrap();
        let encoded = encode_lookup_attributes(&tuple, CTA_TUPLE_ORIG, 32123, Some(0x12345678));
        let tuple_attr = find_attribute(&encoded, CTA_TUPLE_ORIG)
            .unwrap()
            .expect("tuple attribute");
        assert!(find_attribute(tuple_attr, CTA_TUPLE_IP).unwrap().is_some());
        assert!(
            find_attribute(tuple_attr, CTA_TUPLE_PROTO)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            find_attribute(&encoded, CTA_ZONE).unwrap(),
            Some(32123_u16.to_be_bytes().as_slice())
        );
        assert_eq!(
            find_attribute(&encoded, CTA_ID).unwrap(),
            Some(0x12345678_u32.to_be_bytes().as_slice())
        );
    }

    #[test]
    fn encodes_ipv6_icmp_attributes_without_zone_or_id_when_absent() {
        let tuple = ConntrackTuple {
            source: "fd00:64::1".parse().unwrap(),
            destination: "2001:db8::7".parse().unwrap(),
            protocol: IPPROTO_ICMPV6,
            transport: TransportTuple::Icmp {
                id: 9,
                kind: 128,
                code: 0,
            },
        };
        let encoded = encode_lookup_attributes(&tuple, CTA_TUPLE_REPLY, 0, None);
        let outer = find_attribute(&encoded, CTA_TUPLE_REPLY).unwrap().unwrap();
        let ip = find_attribute(outer, CTA_TUPLE_IP).unwrap().unwrap();
        assert_eq!(
            find_attribute(ip, CTA_IP_V6_SRC).unwrap().unwrap().len(),
            16
        );
        let protocol = find_attribute(outer, CTA_TUPLE_PROTO).unwrap().unwrap();
        assert_eq!(
            find_attribute(protocol, CTA_PROTO_ICMPV6_ID)
                .unwrap()
                .unwrap(),
            9_u16.to_be_bytes().as_slice()
        );
        assert!(find_attribute(&encoded, CTA_ZONE).unwrap().is_none());
        assert!(find_attribute(&encoded, CTA_ID).unwrap().is_none());
    }

    #[test]
    fn encodes_ipv4_icmp_and_unknown_protocol_attributes_without_port_fields() {
        let icmp = ConntrackTuple {
            source: "10.64.0.1".parse().unwrap(),
            destination: "198.51.100.7".parse().unwrap(),
            protocol: IPPROTO_ICMP,
            transport: TransportTuple::Icmp {
                id: 1234,
                kind: 8,
                code: 0,
            },
        };
        let encoded = encode_lookup_attributes(&icmp, CTA_TUPLE_ORIG, 0, None);
        let outer = find_attribute(&encoded, CTA_TUPLE_ORIG).unwrap().unwrap();
        let protocol = find_attribute(outer, CTA_TUPLE_PROTO).unwrap().unwrap();
        assert_eq!(
            find_attribute(protocol, CTA_PROTO_ICMP_ID)
                .unwrap()
                .unwrap(),
            1234_u16.to_be_bytes().as_slice()
        );
        assert!(
            find_attribute(protocol, CTA_PROTO_SRC_PORT)
                .unwrap()
                .is_none()
        );

        let unknown = ConntrackTuple {
            protocol: 47,
            transport: TransportTuple::None,
            ..icmp
        };
        let encoded = encode_lookup_attributes(&unknown, CTA_TUPLE_ORIG, 0, None);
        let outer = find_attribute(&encoded, CTA_TUPLE_ORIG).unwrap().unwrap();
        let protocol = find_attribute(outer, CTA_TUPLE_PROTO).unwrap().unwrap();
        assert!(
            find_attribute(protocol, CTA_PROTO_SRC_PORT)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn conntrack_request_headers_are_stable() {
        let tuple = ConntrackTuple::parse(&ipv4_udp_packet()).unwrap();
        let attributes = encode_lookup_attributes(&tuple, CTA_TUPLE_ORIG, 0, None);
        let request = encode_request(IPCTNL_MSG_CT_GET, libc::AF_INET as u8, 11, attributes);
        assert_eq!(
            u32::from_ne_bytes(request[0..4].try_into().unwrap()),
            request.len() as u32
        );
        assert_eq!(
            u16::from_ne_bytes(request[4..6].try_into().unwrap()),
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET
        );
        assert_eq!(
            u16::from_ne_bytes(request[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(u32::from_ne_bytes(request[8..12].try_into().unwrap()), 11);
        assert_eq!(request[16], libc::AF_INET as u8);
    }

    #[tokio::test]
    async fn direct_conntrack_without_worker_reports_stopped_errors() {
        let conntrack = DirectConntrack {
            zone: 1,
            worker: ConntrackWorker(Arc::new(Worker {
                sender: Mutex::new(None),
                thread: Mutex::new(None),
            })),
        };
        let packet = ipv4_udp_packet();
        let key = ConntrackFlowKey::parse(&packet).expect("valid packet parses");
        assert!(ConntrackFlowKey::parse(&[]).is_none());

        let error = conntrack
            .delete_default(&[0xff, 0, 0, 0])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no deletable conntrack tuple"));

        let error = conntrack.delete_default(&packet).await.unwrap_err();
        assert!(error.to_string().contains("ctnetlink worker stopped"));
        let error = conntrack.delete_fallback(key).await.unwrap_err();
        assert!(error.to_string().contains("ctnetlink worker stopped"));
    }

    #[test]
    fn conntrack_tuple_family_matches_address_type() {
        let v4 = ConntrackTuple::parse(&ipv4_udp_packet()).unwrap();
        assert_eq!(v4.family(), libc::AF_INET as u8);
        let v6 = ConntrackTuple {
            source: "fd00:64::1".parse().unwrap(),
            destination: "2001:db8::7".parse().unwrap(),
            protocol: IPPROTO_UDP,
            transport: TransportTuple::Ports {
                source: 1,
                destination: 2,
            },
        };
        assert_eq!(v6.family(), libc::AF_INET6 as u8);
    }

    #[test]
    fn worker_drop_closes_channel_and_joins_thread() {
        let (sender, mut receiver) = mpsc::channel::<WorkerRequest>(1);
        let thread = std::thread::spawn(move || while receiver.blocking_recv().is_some() {});
        let worker = Worker {
            sender: Mutex::new(Some(sender)),
            thread: Mutex::new(Some(thread)),
        };
        // Dropping the worker closes the channel, letting the thread exit so
        // the join completes.
        drop(worker);
    }

    #[tokio::test]
    async fn delete_reports_worker_stopped_when_queue_is_closed() {
        let (sender, receiver) = mpsc::channel(WORK_QUEUE_CAPACITY);
        drop(receiver);
        let conntrack = DirectConntrack {
            zone: 1,
            worker: ConntrackWorker(Arc::new(Worker {
                sender: Mutex::new(Some(sender)),
                thread: Mutex::new(None),
            })),
        };
        let key = ConntrackFlowKey::parse(&ipv4_udp_packet()).unwrap();
        let error = conntrack.delete_fallback(key).await.unwrap_err();
        assert!(error.to_string().contains("ctnetlink worker stopped"));
    }

    #[tokio::test]
    async fn delete_reports_worker_stopped_when_response_is_dropped() {
        let (sender, mut receiver) = mpsc::channel(WORK_QUEUE_CAPACITY);
        let conntrack = DirectConntrack {
            zone: 1,
            worker: ConntrackWorker(Arc::new(Worker {
                sender: Mutex::new(Some(sender)),
                thread: Mutex::new(None),
            })),
        };
        // A worker that accepts requests but never answers drops the oneshot
        // sender, which must surface as a stopped-worker error.
        let drainer = tokio::spawn(async move { while receiver.recv().await.is_some() {} });
        let key = ConntrackFlowKey::parse(&ipv4_udp_packet()).unwrap();
        let error = conntrack.delete_fallback(key).await.unwrap_err();
        assert!(error.to_string().contains("ctnetlink worker stopped"));
        drop(conntrack);
        drainer.await.unwrap();
    }

    #[tokio::test]
    async fn direct_conntrack_worker_opens_flushes_and_deletes_idempotently() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let conntrack = DirectConntrack::open(32124).unwrap();
        let key = conntrack.delete_default(&ipv4_udp_packet()).await.unwrap();
        assert_eq!(key, ConntrackFlowKey::parse(&ipv4_udp_packet()).unwrap());
        conntrack.delete_fallback(key).await.unwrap();
    }
}
