//! Local Unix-socket management server and its bounded request lifecycle.

use super::{DaemonState, ManagementOpcode, encode_routes, encode_status};
use crate::wire::Writer;
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{RwLock, Semaphore},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

const MAX_MANAGEMENT_CONNECTIONS: usize = 64;
const MANAGEMENT_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
struct StatusSocketIdentity {
    device: u64,
    inode: u64,
    uid: u32,
}

/// Owns a successfully bound Unix status listener and its pathname. Cleanup
/// is skipped when another process has replaced that pathname.
pub struct BoundStatusSocket {
    listener: UnixListener,
    path: PathBuf,
    identity: StatusSocketIdentity,
    armed: bool,
}

impl BoundStatusSocket {
    fn cleanup(&mut self) -> io::Result<()> {
        if !self.armed {
            return Ok(());
        }
        let result = remove_if_identity_matches(&self.path, self.identity);
        if result.is_ok() {
            self.armed = false;
        }
        result
    }
}

impl Drop for BoundStatusSocket {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            tracing::warn!(path = %self.path.display(), %error, "failed to remove owned status socket");
        }
    }
}

fn socket_identity(path: &Path) -> io::Result<StatusSocketIdentity> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "status path is not a Unix socket",
        ));
    }
    Ok(StatusSocketIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        uid: metadata.uid(),
    })
}

fn remove_if_identity_matches(path: &Path, expected: StatusSocketIdentity) -> io::Result<()> {
    match socket_identity(path) {
        Ok(actual) if actual == expected => std::fs::remove_file(path),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

struct StatusProbeSocket(libc::c_int);

impl Drop for StatusProbeSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// Perform an immediate local liveness probe. A backlog-full listener looks
/// like an in-progress nonblocking connect and is therefore conservatively
/// occupied; only an explicit refusal proves a stale pathname.
fn status_socket_is_stale(path: &Path) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let _socket = StatusProbeSocket(fd);
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() + 1 > address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "status socket path exceeds the platform limit",
        ));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = length as u8;
    }
    let connected = unsafe {
        libc::connect(
            fd,
            std::ptr::from_ref(&address).cast::<libc::sockaddr>(),
            length as libc::socklen_t,
        )
    } == 0;
    if connected {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ECONNREFUSED) => Ok(true),
        Some(libc::EAGAIN | libc::EINPROGRESS | libc::EALREADY) => Ok(false),
        _ => Err(error),
    }
}

/// Bind the management socket synchronously and transfer pathname ownership
/// to the returned guard. Active sockets and every non-socket file are kept.
pub fn bind_status_socket(path: impl AsRef<Path>) -> io::Result<BoundStatusSocket> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Ok(identity) = socket_identity(path) {
        if identity.uid != unsafe { geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to replace a foreign-UID status socket",
            ));
        }
        match status_socket_is_stale(path) {
            Ok(true) => remove_if_identity_matches(path, identity)?,
            Ok(false) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "an active daemon already owns this status socket",
                ));
            }
            Err(error) => return Err(error),
        }
    } else if path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "refusing to replace a status path that is not a socket",
        ));
    }
    let listener = UnixListener::bind(path)?;
    let identity = socket_identity(path)?;
    if let Err(error) =
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
    {
        let _ = remove_if_identity_matches(path, identity);
        return Err(error);
    }
    Ok(BoundStatusSocket {
        listener,
        path: path.to_owned(),
        identity,
        armed: true,
    })
}

/// Serves binary requests over a local Unix socket without a shutdown source.
pub async fn serve(path: impl AsRef<Path>, state: Arc<RwLock<DaemonState>>) -> io::Result<()> {
    serve_until_cancelled(path, state, CancellationToken::new()).await
}

pub async fn serve_until_cancelled(
    path: impl AsRef<Path>,
    state: Arc<RwLock<DaemonState>>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let listener = bind_status_socket(path)?;
    serve_bound_until_cancelled(listener, state, cancellation).await
}

/// Serve an already-owned listener, retaining its guard until clients finish.
pub async fn serve_bound_until_cancelled(
    mut bound: BoundStatusSocket,
    state: Arc<RwLock<DaemonState>>,
    cancellation: CancellationToken,
) -> io::Result<()> {
    let served = async {
        let permits = Arc::new(Semaphore::new(MAX_MANAGEMENT_CONNECTIONS));
        let mut clients = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                biased;
                _ = cancellation.cancelled() => break,
                completed = clients.join_next(), if !clients.is_empty() => {
                    if let Some(Err(error)) = completed {
                        tracing::debug!(%error, "management client task failed");
                    }
                    continue;
                }
                accepted = bound.listener.accept() => accepted?,
            };
            let (stream, _) = accepted;
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                continue;
            };
            let state = state.clone();
            let cancellation = cancellation.clone();
            clients.spawn(async move {
                let _permit = permit;
                tokio::select! {
                    _ = cancellation.cancelled() => {}
                    _ = tokio::time::timeout(MANAGEMENT_REQUEST_TIMEOUT, handle_client(stream, state)) => {}
                }
            });
        }
        while clients.join_next().await.is_some() {}
        Ok(())
    }
    .await;
    let cleanup = bound.cleanup();
    served.and(cleanup)
}

async fn handle_client(mut stream: UnixStream, state: Arc<RwLock<DaemonState>>) {
    let mut header = [0; 3];
    if stream.read_exact(&mut header).await.is_err() {
        return;
    }
    let Ok(opcode) = ManagementOpcode::try_from(header[0]) else {
        return;
    };
    // Pull a fresh status snapshot before answering so the reply is not
    // limited to whatever a polling task last sampled.
    super::request_status_refresh(&state).await;
    let mut body = vec![0; usize::from(u16::from_be_bytes([header[1], header[2]]))];
    if stream.read_exact(&mut body).await.is_err() {
        return;
    }
    let reply = match opcode {
        ManagementOpcode::Status => encode_status(&state.read().await.status),
        ManagementOpcode::Routes => encode_routes(&state.read().await.routes),
        ManagementOpcode::Topology => {
            let mut out = Writer::new();
            out.string(&state.read().await.topology_dot)
                .map(|_| out.finish())
        }
        ManagementOpcode::Pcap => Ok(state.read().await.observability.pcap()),
    };
    if let Ok(reply) = reply {
        for chunk in reply.chunks(u16::MAX as usize) {
            let mut frame = Vec::with_capacity(4 + chunk.len());
            frame.extend_from_slice(&[opcode as u8, 0]);
            frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            frame.extend_from_slice(chunk);
            if stream.write_all(&frame).await.is_err() {
                return;
            }
        }
    }
}

#[cfg(unix)]
unsafe fn geteuid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        observability::{Observability, TrafficCounters},
        status::Status,
    };
    use std::collections::BTreeMap;

    fn state() -> Arc<RwLock<DaemonState>> {
        Arc::new(RwLock::new(DaemonState {
            status: Status {
                node: "test".into(),
                node_identity: None,
                links: Vec::new(),
                circuits: Vec::new(),
                flow_count: 0,
                topology_nodes: 0,
                topology_generation: 0,
                supervised_tasks: 0,
                shutting_down: false,
                last_shutdown_error: None,
                circuit_traffic: BTreeMap::<String, TrafficCounters>::new(),
                acl_rejections: BTreeMap::new(),
            },
            routes: Vec::new(),
            observability: Arc::new(Observability::new(0)),
            topology_dot: "digraph tinect {}\n".into(),
            status_refresh_requested: Arc::new(tokio::sync::Notify::new()),
            status_refresh_done: Arc::new(tokio::sync::Notify::new()),
            status_refresh_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }))
    }

    #[tokio::test]
    async fn cancellation_stops_the_management_listener() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let cancellation = CancellationToken::new();
        let listener_path = path.clone();
        let listener_cancellation = cancellation.clone();
        let task = tokio::spawn(async move {
            serve_until_cancelled(listener_path, state(), listener_cancellation).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("management listener starts");
        let _client = UnixStream::connect(&path).await.unwrap();
        // Keep a request body pending while shutdown starts. The listener must
        // cancel and join this accepted handler before returning.
        tokio::task::yield_now().await;
        cancellation.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("cancellation stops listener and its accepted clients")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn status_socket_guard_preserves_active_and_non_socket_paths() {
        let directory = tempfile::tempdir().unwrap();
        let regular = directory.path().join("regular.sock");
        std::fs::write(&regular, "do not delete").unwrap();
        assert!(bind_status_socket(&regular).is_err());
        assert_eq!(std::fs::read_to_string(&regular).unwrap(), "do not delete");

        let path = directory.path().join("active.sock");
        let active = bind_status_socket(&path).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        let Err(conflict) = bind_status_socket(&path) else {
            panic!("an active status socket must not be replaced")
        };
        assert_eq!(conflict.kind(), io::ErrorKind::AddrInUse);
        drop(active);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn stale_guard_cannot_remove_a_rebound_socket() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let old = bind_status_socket(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let replacement = bind_status_socket(&path).unwrap();
        drop(old);
        assert!(socket_identity(&path).is_ok());
        drop(replacement);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn management_handlers_return_each_supported_opcode() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let cancellation = CancellationToken::new();
        let listener_path = path.clone();
        let listener_cancellation = cancellation.clone();
        let task = tokio::spawn(async move {
            serve_until_cancelled(listener_path, state(), listener_cancellation).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("management listener starts");

        for opcode in [
            ManagementOpcode::Status,
            ManagementOpcode::Routes,
            ManagementOpcode::Topology,
            ManagementOpcode::Pcap,
        ] {
            let mut client = UnixStream::connect(&path).await.unwrap();
            client.write_all(&[opcode as u8, 0, 0]).await.unwrap();
            let mut header = [0_u8; 4];
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                client.read_exact(&mut header),
            )
            .await
            .expect("management response header")
            .unwrap();
            assert_eq!(header[0], opcode as u8);
            assert_eq!(header[1], 0);
            let body_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
            let mut body = vec![0_u8; body_len];
            client.read_exact(&mut body).await.unwrap();
        }

        cancellation.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("management listener stops")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn unknown_management_opcode_is_dropped_without_a_reply() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let cancellation = CancellationToken::new();
        let listener_path = path.clone();
        let listener_cancellation = cancellation.clone();
        let task = tokio::spawn(async move {
            serve_until_cancelled(listener_path, state(), listener_cancellation).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("management listener starts");

        let mut client = UnixStream::connect(&path).await.unwrap();
        client.write_all(&[0xff, 0, 0]).await.unwrap();
        let mut response = [0_u8; 1];
        assert!(client.read_exact(&mut response).await.is_err());

        cancellation.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("management listener stops")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn refuses_to_replace_a_regular_management_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        std::fs::write(&path, b"not a socket").unwrap();
        let error = serve(&path, state()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    }

    #[tokio::test]
    async fn malformed_clients_are_dropped_without_stalling_shutdown() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("status.sock");
        let cancellation = CancellationToken::new();
        let listener_path = path.clone();
        let listener_cancellation = cancellation.clone();
        let task = tokio::spawn(async move {
            serve_until_cancelled(listener_path, state(), listener_cancellation).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !path.exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // A client may disconnect before a complete management header or its
        // declared body arrives.  Both reads are terminal for that client,
        // not fatal to the listener.
        let mut partial = UnixStream::connect(&path).await.unwrap();
        partial
            .write_all(&[ManagementOpcode::Status as u8])
            .await
            .unwrap();
        drop(partial);
        let mut truncated = UnixStream::connect(&path).await.unwrap();
        truncated
            .write_all(&[ManagementOpcode::Status as u8, 0, 4, 1, 2])
            .await
            .unwrap();
        drop(truncated);
        tokio::task::yield_now().await;

        cancellation.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn listener_reports_unusable_parent_directory() {
        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().join("parent");
        std::fs::write(&parent, b"regular file").unwrap();
        let error = serve(parent.join("status.sock"), state())
            .await
            .unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::AlreadyExists
                | io::ErrorKind::NotADirectory
                | io::ErrorKind::PermissionDenied
        ));
    }
}
