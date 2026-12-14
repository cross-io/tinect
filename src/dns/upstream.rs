//! DNS wire exchanges with configured upstream servers.

use crate::config::DnsServer;
use anyhow::{Context, Result, anyhow};
use hickory_proto::op::Message;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Notify, OwnedMutexGuard},
};

/// Sends a DNS wire query to `server` over UDP, retrying over TCP when the
/// UDP response is truncated.
pub(crate) async fn query_upstream(server: &DnsServer, wire: &[u8]) -> Result<Message> {
    match forward_udp(server, wire, upstream_udp_pool()).await {
        Ok(response) if !response.metadata.truncation => Ok(response),
        Ok(_) => forward_tcp(server, wire).await,
        Err(error) => Err(error),
    }
}

const MAX_UPSTREAM_UDP_SOCKETS: usize = 4;

/// A small process-local pool of connected UDP sockets. Each socket is
/// serialized while a request is in flight, which preserves the response
/// matching guarantees of the original one-socket-per-query implementation;
/// multiple slots still allow concurrent upstream queries.
#[derive(Default)]
struct UdpSocketPool {
    slots: tokio::sync::Mutex<HashMap<SocketAddr, Vec<UdpSocketSlot>>>,
    available: Arc<Notify>,
}

struct UdpSocketSlot {
    socket: Arc<tokio::sync::Mutex<UdpSocket>>,
    gate: Arc<tokio::sync::Mutex<()>>,
    next_id: Arc<AtomicU32>,
}

struct UdpSocketLease {
    socket: Arc<tokio::sync::Mutex<UdpSocket>>,
    next_id: Arc<AtomicU32>,
    _gate: OwnedMutexGuard<()>,
    available: Arc<Notify>,
}

impl Drop for UdpSocketLease {
    fn drop(&mut self) {
        self.available.notify_one();
    }
}

impl UdpSocketPool {
    async fn acquire(&self, server: SocketAddr) -> Result<UdpSocketLease> {
        loop {
            let notified = self.available.notified();
            tokio::pin!(notified);
            // Register before inspecting capacity. A release can otherwise
            // notify before the first poll, and multiple releases can merge.
            notified.as_mut().enable();
            let can_create = {
                let slots = self.slots.lock().await;
                let server_slots = slots.get(&server);
                if let Some(server_slots) = server_slots {
                    for slot in server_slots {
                        if let Ok(gate) = slot.gate.clone().try_lock_owned() {
                            return Ok(UdpSocketLease {
                                socket: slot.socket.clone(),
                                next_id: slot.next_id.clone(),
                                _gate: gate,
                                available: self.available.clone(),
                            });
                        }
                    }
                    server_slots.len() < MAX_UPSTREAM_UDP_SOCKETS
                } else {
                    true
                }
            };
            if !can_create {
                notified.await;
                continue;
            }

            // Socket creation can involve asynchronous OS work. Keep it outside
            // the pool lock so an unavailable upstream does not block other
            // servers from acquiring their sockets.
            let bind = if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(server).await?;
            let slot = UdpSocketSlot {
                socket: Arc::new(tokio::sync::Mutex::new(socket)),
                gate: Arc::new(tokio::sync::Mutex::new(())),
                next_id: Arc::new(AtomicU32::new(1)),
            };
            let gate = slot.gate.clone().lock_owned().await;

            let mut slots = self.slots.lock().await;
            let server_slots = slots.entry(server).or_default();
            // Another task may have installed a slot while this socket was being
            // created. Prefer an idle existing slot, and never exceed the cap.
            for existing in server_slots.iter() {
                if let Ok(existing_gate) = existing.gate.clone().try_lock_owned() {
                    return Ok(UdpSocketLease {
                        socket: existing.socket.clone(),
                        next_id: existing.next_id.clone(),
                        _gate: existing_gate,
                        available: self.available.clone(),
                    });
                }
            }
            if server_slots.len() < MAX_UPSTREAM_UDP_SOCKETS {
                let socket = slot.socket.clone();
                let next_id = slot.next_id.clone();
                server_slots.push(slot);
                return Ok(UdpSocketLease {
                    socket,
                    next_id,
                    _gate: gate,
                    available: self.available.clone(),
                });
            }
            drop(slots);
            // The newly-created slot lost a capacity race. Its gate and socket
            // are dropped here; wait for a real slot to become available.
            drop(gate);
            notified.await;
        }
    }
}

fn upstream_udp_pool() -> &'static UdpSocketPool {
    static POOL: OnceLock<UdpSocketPool> = OnceLock::new();
    POOL.get_or_init(UdpSocketPool::default)
}

async fn forward_udp(server: &DnsServer, wire: &[u8], pool: &UdpSocketPool) -> Result<Message> {
    let request = Message::from_vec(wire)?;
    let lease = pool.acquire(server.socket_addr()).await?;
    let socket = lease.socket.lock().await;
    let mut response = vec![0u8; 65_535];
    // A pooled socket can still contain a duplicate or delayed response from
    // its previous request. Drain it, then use a socket-local upstream ID so
    // the client-controlled DNS ID cannot make that response look current.
    while socket.try_recv(&mut response).is_ok() {}
    let upstream_id = loop {
        let id = lease.next_id.fetch_add(1, Ordering::Relaxed) as u16;
        if id != 0 {
            break id;
        }
    };
    let mut upstream_wire = wire.to_vec();
    upstream_wire[..2].copy_from_slice(&upstream_id.to_be_bytes());
    socket.send(&upstream_wire).await?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(anyhow!("upstream DNS UDP timeout"));
        }
        let size = tokio::time::timeout(remaining, socket.recv(&mut response))
            .await
            .context("upstream DNS UDP timeout")??;
        let response = Message::from_vec(&response[..size])?;
        if response.metadata.id != upstream_id || response.queries != request.queries {
            continue;
        }
        let mut response = response;
        response.metadata.id = request.metadata.id;
        return Ok(response);
    }
}

async fn forward_tcp(server: &DnsServer, wire: &[u8]) -> Result<Message> {
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = TcpStream::connect(server.socket_addr()).await?;
        stream.write_u16(u16::try_from(wire.len())?).await?;
        stream.write_all(wire).await?;
        let size = usize::from(stream.read_u16().await?);
        let mut response = vec![0u8; size];
        stream.read_exact(&mut response).await?;
        let response = Message::from_vec(&response)?;
        validate_dns_response(wire, &response)?;
        Ok(response)
    })
    .await
    .context("upstream DNS TCP exchange timeout")?
}

pub(crate) fn validate_dns_response(request: &[u8], response: &Message) -> Result<()> {
    let request = Message::from_vec(request)?;
    if response.metadata.id != request.metadata.id || response.queries != request.queries {
        return Err(anyhow!("upstream DNS response does not match its request"));
    }
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::Query,
        rr::{Name, RData, Record, RecordType, rdata::A},
    };
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc;

    #[test]
    fn mismatched_and_malformed_responses_are_rejected() {
        let request = Message::query();
        let mut response = Message::response(2, hickory_proto::op::OpCode::Query);
        assert!(validate_dns_response(&request.to_vec().unwrap(), &response).is_err());
        response.metadata.id = request.metadata.id;
        response.queries.push(Query::query(
            Name::from_ascii("different.test.").unwrap(),
            RecordType::A,
        ));
        assert!(validate_dns_response(&request.to_vec().unwrap(), &response).is_err());
        assert!(validate_dns_response(&[1, 2, 3], &response).is_err());
    }

    #[tokio::test]
    async fn upstream_udp_queries_reuse_a_socket_for_the_same_server() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (peer_tx, mut peer_rx) = mpsc::channel(2);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let mut wire = vec![0_u8; 512];
                let (size, peer) = upstream.recv_from(&mut wire).await.unwrap();
                peer_tx.send(peer).await.unwrap();
                let request = Message::from_vec(&wire[..size]).unwrap();
                let mut response = Message::response(request.metadata.id, request.metadata.op_code);
                response.queries = request.queries;
                upstream
                    .send_to(&response.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });

        for id in [1, 2] {
            let mut request = Message::query();
            request.metadata.id = id;
            request.queries.push(Query::query(
                Name::from_ascii("reuse.test.").unwrap(),
                RecordType::A,
            ));
            query_upstream(
                &DnsServer::from_socket_addr(address),
                &request.to_vec().unwrap(),
            )
            .await
            .unwrap();
        }
        let first = peer_rx.recv().await.unwrap();
        let second = peer_rx.recv().await.unwrap();
        assert_eq!(first, second);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn upstream_udp_queries_ignore_delayed_responses_on_reused_socket() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut wire = vec![0_u8; 512];
            let (size, peer) = upstream.recv_from(&mut wire).await.unwrap();
            let first = Message::from_vec(&wire[..size]).unwrap();
            let first_id = first.metadata.id;
            let mut first_response = Message::response(first_id, first.metadata.op_code);
            first_response.queries = first.queries;
            first_response.answers.push(Record::from_rdata(
                Name::from_ascii("stale.test.").unwrap(),
                60,
                RData::A(A("192.0.2.1".parse().unwrap())),
            ));
            upstream
                .send_to(&first_response.to_vec().unwrap(), peer)
                .await
                .unwrap();

            let (size, peer) = upstream.recv_from(&mut wire).await.unwrap();
            let second = Message::from_vec(&wire[..size]).unwrap();
            assert_ne!(first_id, second.metadata.id);
            let mut stale_response = Message::response(first_id, second.metadata.op_code);
            stale_response.queries = second.queries.clone();
            stale_response.answers.push(Record::from_rdata(
                Name::from_ascii("stale.test.").unwrap(),
                60,
                RData::A(A("192.0.2.9".parse().unwrap())),
            ));
            upstream
                .send_to(&stale_response.to_vec().unwrap(), peer)
                .await
                .unwrap();
            let mut second_response =
                Message::response(second.metadata.id, second.metadata.op_code);
            second_response.queries = second.queries;
            second_response.answers.push(Record::from_rdata(
                Name::from_ascii("stale.test.").unwrap(),
                60,
                RData::A(A("192.0.2.2".parse().unwrap())),
            ));
            upstream
                .send_to(&second_response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });

        let mut request = Message::query();
        request.metadata.id = 4242;
        request.queries.push(Query::query(
            Name::from_ascii("stale.test.").unwrap(),
            RecordType::A,
        ));
        let wire = request.to_vec().unwrap();
        query_upstream(&DnsServer::from_socket_addr(address), &wire)
            .await
            .unwrap();
        let response = query_upstream(&DnsServer::from_socket_addr(address), &wire)
            .await
            .unwrap();
        assert_eq!(response.metadata.id, request.metadata.id);
        assert!(matches!(
            &response.answers[0].data,
            RData::A(address) if address.0 == "192.0.2.2".parse::<Ipv4Addr>().unwrap()
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn udp_socket_pool_reuses_idle_slots_and_waits_for_capacity() {
        let pool = Arc::new(UdpSocketPool::default());
        let server: SocketAddr = "127.0.0.1:9".parse().unwrap();

        // An IPv6 upstream binds an IPv6 wildcard socket.
        drop(pool.acquire("[::1]:9".parse().unwrap()).await.unwrap());

        let first = pool.acquire(server).await.unwrap();
        // The only slot is busy, so a second lease creates another slot.
        let second = pool.acquire(server).await.unwrap();
        assert_eq!(pool.slots.lock().await[&server].len(), 2);
        // Dropping a lease makes its slot reusable instead of creating more.
        drop(second);
        let reused = pool.acquire(server).await.unwrap();
        assert_eq!(pool.slots.lock().await[&server].len(), 2);
        drop(reused);

        // With every slot busy at capacity, acquirers wait for a release.
        let mut leases = vec![first];
        while leases.len() < MAX_UPSTREAM_UDP_SOCKETS {
            leases.push(pool.acquire(server).await.unwrap());
        }
        let waiting = {
            let pool = pool.clone();
            tokio::spawn(async move { pool.acquire(server).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        drop(leases.pop());
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udp_socket_pool_wakes_multiple_waiters_after_repeated_releases() {
        let pool = Arc::new(UdpSocketPool::default());
        let server: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let mut leases = Vec::new();
        for _ in 0..MAX_UPSTREAM_UDP_SOCKETS {
            leases.push(pool.acquire(server).await.unwrap());
        }
        let start = Arc::new(tokio::sync::Barrier::new(3));
        let waiters = (0..2)
            .map(|_| {
                let pool = pool.clone();
                let start = start.clone();
                tokio::spawn(async move {
                    start.wait().await;
                    pool.acquire(server).await.unwrap()
                })
            })
            .collect::<Vec<_>>();
        start.wait().await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        drop(leases.pop());
        drop(leases.pop());
        tokio::time::timeout(Duration::from_secs(2), async {
            for waiter in waiters {
                drop(waiter.await.unwrap());
            }
        })
        .await
        .expect("both released socket slots must admit waiters");
        assert_eq!(
            pool.slots.lock().await[&server].len(),
            MAX_UPSTREAM_UDP_SOCKETS
        );
        drop(leases);
        let final_lease = pool.acquire(server).await.unwrap();
        drop(final_lease);
    }

    #[tokio::test]
    async fn forward_udp_skips_wrapping_zero_ids_and_rejects_garbage() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut wire = vec![0_u8; 512];
            let (size, peer) = upstream.recv_from(&mut wire).await.unwrap();
            let request = Message::from_vec(&wire[..size]).unwrap();
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.queries = request.queries;
            upstream
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        });
        let pool = UdpSocketPool::default();
        let server = DnsServer::from_socket_addr(address);
        let mut request = Message::query();
        request.metadata.id = 555;
        request.queries.push(Query::query(
            Name::from_ascii("wrap.test.").unwrap(),
            RecordType::A,
        ));
        let wire = request.to_vec().unwrap();

        // Seed the pool, then force the next upstream ID to wrap through zero.
        drop(pool.acquire(address).await.unwrap());
        pool.slots.lock().await[&address][0]
            .next_id
            .store(0xffff_0000, Ordering::Relaxed);
        let response = forward_udp(&server, &wire, &pool).await.unwrap();
        assert_eq!(response.metadata.id, request.metadata.id);
        server_task.await.unwrap();

        assert!(forward_udp(&server, &[1, 2, 3], &pool).await.is_err());
    }

    #[tokio::test]
    async fn tcp_upstream_exchange_reports_connect_failures() {
        // Nothing listens on the loopback discard port.
        let server = DnsServer::from_socket_addr("127.0.0.1:9".parse().unwrap());
        let mut request = Message::query();
        request.queries.push(Query::query(
            Name::from_ascii("refused.test.").unwrap(),
            RecordType::A,
        ));
        assert!(
            forward_tcp(&server, &request.to_vec().unwrap())
                .await
                .is_err()
        );
    }
}
