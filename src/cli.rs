//! The `tinect` command line.
//!
//! Key management and configuration checks run locally. Read-only daemon
//! commands only query a local Unix management socket or render a static
//! configuration fallback; `up` hands over to the daemon composition root.

use crate::{config::Config, daemon, identity, observability::Observability, status};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const CLI_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (git ",
    env!("VERGEN_GIT_SHA"),
    ")"
);

#[derive(Parser)]
#[command(
    name = "tinect",
    version = CLI_VERSION,
    about = "A static, policy-driven layer-3 overlay network"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Keygen {
        #[arg(long)]
        output: PathBuf,
    },
    /// Print the public key derived from an Ed25519 private key.
    Pubkey {
        /// Read the Base64 private key from this file.
        #[arg(long, conflicts_with = "secret")]
        key: Option<PathBuf>,
        /// Base64-encoded Ed25519 private key.
        #[arg(long, conflicts_with = "key")]
        secret: Option<String>,
    },
    Check {
        config: PathBuf,
    },
    Status {
        #[command(flatten)]
        target: DaemonTargetArgs,
    },
    Routes {
        #[command(flatten)]
        target: DaemonTargetArgs,
    },
    Topology {
        #[command(flatten)]
        target: DaemonTargetArgs,
    },
    Pcap {
        #[command(flatten)]
        target: DaemonTargetArgs,
        #[arg(long)]
        output: PathBuf,
    },
    Up {
        config: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
}

/// Runs the `tinect` command line: initializes timing and logging, parses
/// the process arguments, and dispatches the selected subcommand.
pub async fn run() -> Result<()> {
    let timing = crate::timing::initialize().map_err(anyhow::Error::msg)?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "tinect=info".into()),
        )
        .with_target(true)
        .with_ansi(false)
        .compact()
        .init();
    if timing.name != "production" {
        tracing::warn!(
            profile = timing.name,
            "integration-test timing profile enabled"
        );
    }
    let cli = Cli::parse();
    run_command(cli.command).await
}

async fn run_command(command: Cmd) -> Result<()> {
    match command {
        Cmd::Keygen { output } => {
            let key = identity::generate();
            identity::save_secret(&output, &key)?;
            println!(
                "node_id: {}\npublic_key: {}",
                identity::NodeId::of(&key.verifying_key()),
                identity::encode_public(&key.verifying_key())
            );
        }
        Cmd::Pubkey { key, secret } => {
            let key = load_identity_argument(key, secret)?;
            println!("{}", identity::encode_public(&key.verifying_key()));
        }
        Cmd::Check { config } => {
            let c = Config::load(config)?;
            println!("valid configuration for {}", c.id)
        }
        Cmd::Status { target } => match resolve_daemon_target(target)? {
            DaemonTarget::Config(c) => {
                let fallback = static_state(&c).status;
                print_daemon_or_fallback(c.status_socket(), "status\n", fallback).await?;
            }
            DaemonTarget::Socket(socket) => print_daemon_reply(socket, "status\n").await?,
        },
        Cmd::Routes { target } => match resolve_daemon_target(target)? {
            DaemonTarget::Config(c) => {
                let fallback = static_state(&c).routes;
                print_daemon_or_fallback(c.status_socket(), "routes\n", fallback).await?;
            }
            DaemonTarget::Socket(socket) => print_daemon_reply(socket, "routes\n").await?,
        },
        Cmd::Topology { target } => match resolve_daemon_target(target)? {
            DaemonTarget::Config(c) => {
                let reply = status::request(c.status_socket(), "topology\n")
                    .await
                    .context("requesting topology")?;
                print!("{}", decode_topology_reply(&reply)?);
            }
            DaemonTarget::Socket(socket) => print_daemon_reply(socket, "topology\n").await?,
        },
        Cmd::Pcap { target, output } => {
            let socket = match resolve_daemon_target(target)? {
                DaemonTarget::Config(c) => c.status_socket(),
                DaemonTarget::Socket(socket) => socket,
            };
            let reply = status::request(socket, "pcap\n")
                .await
                .context("requesting packet capture")?;
            std::fs::write(&output, reply)?;
            println!("wrote {}", output.display());
        }
        Cmd::Up { config, dry_run } => daemon::application::up(config, dry_run).await?,
    }
    Ok(())
}

/// Locates a running daemon. A configuration file remains useful because
/// read-only commands can fall back to a deterministic static snapshot when
/// the daemon is not running. Without an explicit target, a single running
/// daemon in the platform default socket directory is selected automatically.
#[derive(clap::Args)]
struct DaemonTargetArgs {
    /// Configuration file; preserves static fallback for status and routes.
    #[arg(value_name = "CONFIG", conflicts_with_all = ["socket", "node"])]
    config: Option<PathBuf>,
    /// Exact local Unix management socket path.
    #[arg(long, value_name = "PATH", conflicts_with = "node")]
    socket: Option<PathBuf>,
    /// Node ID; derives the platform default management socket path.
    #[arg(long, value_name = "ID")]
    node: Option<String>,
}

enum DaemonTarget {
    Config(Box<Config>),
    Socket(String),
}

fn resolve_daemon_target(target: DaemonTargetArgs) -> Result<DaemonTarget> {
    match (target.config, target.socket, target.node) {
        (Some(config), None, None) => Ok(DaemonTarget::Config(Box::new(Config::load(config)?))),
        (None, Some(socket), None) => Ok(DaemonTarget::Socket(socket.display().to_string())),
        (None, None, Some(node)) => {
            if node.is_empty()
                || node == "."
                || node == ".."
                || node.contains('/')
                || node.contains('\0')
                || node.chars().any(char::is_control)
            {
                anyhow::bail!(
                    "--node must be a non-empty node ID without path separators, dot paths, NUL bytes, or control characters"
                )
            }
            Ok(DaemonTarget::Socket(Config::default_status_socket(&node)))
        }
        (None, None, None) => Ok(DaemonTarget::Socket(discover_daemon_socket()?)),
        _ => anyhow::bail!("provide at most one of CONFIG, --socket, or --node"),
    }
}

fn discover_daemon_socket() -> Result<String> {
    discover_daemon_socket_in(Path::new(Config::default_status_socket_dir()))
}

fn discover_daemon_socket_in(directory: &Path) -> Result<String> {
    let entries = std::fs::read_dir(directory).with_context(|| {
        format!(
            "no daemon target was supplied and cannot read {}",
            directory.display()
        )
    })?;
    let mut sockets = Vec::new();
    for entry in entries {
        let entry = entry?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if std::fs::symlink_metadata(entry.path())?
                .file_type()
                .is_socket()
            {
                sockets.push(entry.path());
            }
        }
        #[cfg(not(unix))]
        let _ = entry;
    }
    sockets.sort();
    match sockets.as_slice() {
        [socket] => Ok(socket.display().to_string()),
        [] => anyhow::bail!(
            "no running daemon socket found in {}; provide CONFIG, --node, or --socket",
            directory.display()
        ),
        _ => anyhow::bail!(
            "multiple daemon sockets found in {}: {}; provide --node or --socket",
            directory.display(),
            sockets
                .iter()
                .map(|socket| socket.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

async fn print_daemon_reply(socket: String, command: &str) -> Result<()> {
    let reply = status::request(socket, command)
        .await
        .context("requesting daemon status")?;
    print!("{}", decode_daemon_reply(command, &reply)?);
    Ok(())
}

fn load_identity_argument(
    key_path: Option<PathBuf>,
    secret: Option<String>,
) -> Result<ed25519_dalek::SigningKey> {
    match (key_path, secret) {
        (Some(path), None) => identity::load_secret(path).context("loading private key"),
        (None, Some(secret)) => identity::decode_secret(&secret).context("decoding private key"),
        (None, None) | (Some(_), Some(_)) => {
            anyhow::bail!("provide exactly one of --key or --secret")
        }
    }
}

/// Prefer a live daemon snapshot, but keep read-only CLI commands useful
/// before the daemon is started. JSON is only CLI presentation, never socket wire data.
async fn print_daemon_or_fallback<T>(socket: String, command: &str, fallback: T) -> Result<()>
where
    T: Serialize,
{
    match status::request(socket, command).await {
        Ok(reply) => print!("{}", decode_daemon_reply(command, &reply)?),
        Err(_) => println!("{}", serde_json::to_string_pretty(&fallback)?),
    }
    Ok(())
}

fn decode_topology_reply(reply: &[u8]) -> Result<String> {
    let mut input = crate::wire::Reader::new(reply);
    let dot = input.string().context("decoding topology response")?;
    input.finish().context("decoding topology response")?;
    Ok(dot)
}

fn decode_daemon_reply(command: &str, reply: &[u8]) -> Result<String> {
    match command.trim() {
        "status" => Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(
                &status::decode_status(reply).context("decoding status response")?
            )?
        )),
        "routes" => Ok(format!(
            "{}\n",
            serde_json::to_string_pretty(
                &status::decode_routes(reply).context("decoding routes response")?
            )?
        )),
        "topology" => decode_topology_reply(reply),
        _ => anyhow::bail!("unsupported daemon response"),
    }
}

fn static_state(config: &Config) -> status::DaemonState {
    daemon::runtime::initial_daemon_state(config, Arc::new(Observability::new(0)))
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_reports_the_package_version() {
        assert_eq!(Cli::command().get_version(), Some(CLI_VERSION));
    }

    #[test]
    fn read_only_commands_accept_config_socket_or_node() {
        let config = Cli::try_parse_from(["tinect", "status", "node.yaml"]).unwrap();
        assert!(matches!(config.command, Cmd::Status { .. }));
        let socket =
            Cli::try_parse_from(["tinect", "topology", "--socket", "/tmp/a.sock"]).unwrap();
        assert!(matches!(socket.command, Cmd::Topology { .. }));
        let node = Cli::try_parse_from(["tinect", "routes", "--node", "a"]).unwrap();
        assert!(matches!(node.command, Cmd::Routes { .. }));
        assert!(Cli::try_parse_from(["tinect", "status", "node.yaml", "--node", "a"]).is_err());
        assert!(Cli::try_parse_from(["tinect", "reload", "node.yaml"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn omitted_target_discovers_exactly_one_socket() {
        use std::os::unix::net::UnixListener;

        let directory = tempfile::tempdir().unwrap();
        assert!(discover_daemon_socket_in(directory.path()).is_err());
        let first = directory.path().join("a.sock");
        let _first_listener = UnixListener::bind(&first).unwrap();
        assert_eq!(
            discover_daemon_socket_in(directory.path()).unwrap(),
            first.display().to_string()
        );
        let _second_listener = UnixListener::bind(directory.path().join("b.sock")).unwrap();
        assert!(discover_daemon_socket_in(directory.path()).is_err());
    }

    #[test]
    fn node_target_uses_the_default_socket_without_loading_configuration() {
        let target = resolve_daemon_target(DaemonTargetArgs {
            config: None,
            socket: None,
            node: Some("edge-a".into()),
        })
        .unwrap();
        let DaemonTarget::Socket(socket) = target else {
            panic!("expected socket target");
        };
        assert_eq!(socket, Config::default_status_socket("edge-a"));
        assert!(
            resolve_daemon_target(DaemonTargetArgs {
                config: None,
                socket: None,
                node: Some("../unsafe".into()),
            })
            .is_err()
        );
    }

    #[test]
    fn public_key_can_be_derived_from_a_file_or_inline_secret() {
        let signing_key = identity::generate();
        let expected = signing_key.verifying_key();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("node.key");
        identity::save_secret(&path, &signing_key).unwrap();

        assert_eq!(
            load_identity_argument(Some(path), None)
                .unwrap()
                .verifying_key(),
            expected
        );
        assert_eq!(
            load_identity_argument(
                None,
                Some(identity::encode_secret(&signing_key).expose().to_owned())
            )
            .unwrap()
            .verifying_key(),
            expected
        );
    }

    #[test]
    fn public_key_requires_exactly_one_private_key_source() {
        assert!(load_identity_argument(None, None).is_err());
        assert!(load_identity_argument(Some(PathBuf::from("key")), Some("secret".into())).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn command_dispatch_covers_key_management_and_configuration_check() {
        let directory = tempfile::tempdir().unwrap();
        let key_path = directory.path().join("node.key");
        run_command(Cmd::Keygen {
            output: key_path.clone(),
        })
        .await
        .unwrap();
        let secret = std::fs::read_to_string(&key_path).unwrap();
        run_command(Cmd::Pubkey {
            key: Some(key_path),
            secret: None,
        })
        .await
        .unwrap();
        run_command(Cmd::Pubkey {
            key: None,
            secret: Some(secret),
        })
        .await
        .unwrap();
        run_command(Cmd::Check {
            config: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/client.yaml"),
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn command_dispatch_uses_static_read_only_fallbacks_and_reports_socket_errors() {
        let config = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/client.yaml");
        run_command(Cmd::Status {
            target: DaemonTargetArgs {
                config: Some(config.clone()),
                socket: None,
                node: None,
            },
        })
        .await
        .unwrap();
        run_command(Cmd::Routes {
            target: DaemonTargetArgs {
                config: Some(config.clone()),
                socket: None,
                node: None,
            },
        })
        .await
        .unwrap();
        assert!(
            run_command(Cmd::Topology {
                target: DaemonTargetArgs {
                    config: None,
                    socket: Some("/run/tinect-nonexistent.sock".into()),
                    node: None,
                },
            })
            .await
            .is_err()
        );
        assert!(
            run_command(Cmd::Pcap {
                target: DaemonTargetArgs {
                    config: None,
                    socket: Some("/run/tinect-nonexistent.sock".into()),
                    node: None,
                },
                output: tempfile::tempdir().unwrap().path().join("capture.pcap"),
            })
            .await
            .is_err()
        );
        assert!(
            run_command(Cmd::Status {
                target: DaemonTargetArgs {
                    config: None,
                    socket: Some("/run/tinect-nonexistent.sock".into()),
                    node: None,
                },
            })
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn keygen_fails_when_the_output_directory_does_not_exist() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("missing").join("node.key");
        assert!(run_command(Cmd::Keygen { output }).await.is_err());
    }

    #[tokio::test]
    async fn pubkey_rejects_missing_key_files_and_invalid_inline_secrets() {
        let directory = tempfile::tempdir().unwrap();
        assert!(
            run_command(Cmd::Pubkey {
                key: Some(directory.path().join("missing.key")),
                secret: None,
            })
            .await
            .is_err()
        );
        assert!(
            run_command(Cmd::Pubkey {
                key: None,
                secret: Some("not base64 !!!".into()),
            })
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn check_rejects_missing_and_invalid_configuration_files() {
        let directory = tempfile::tempdir().unwrap();
        assert!(
            run_command(Cmd::Check {
                config: directory.path().join("missing.yaml"),
            })
            .await
            .is_err()
        );
        let invalid = directory.path().join("invalid.yaml");
        std::fs::write(&invalid, "id: \"\"\n").unwrap();
        assert!(run_command(Cmd::Check { config: invalid }).await.is_err());
    }

    /// Minimal configuration that passes validation and points the management
    /// socket at the given path, so read-only commands can be driven against a
    /// stub daemon.
    #[cfg(unix)]
    fn config_yaml_with_status_socket(socket: &std::path::Path) -> String {
        let secret = identity::encode_secret(&identity::generate());
        format!(
            "id: node\nidentity_key: \"{}\"\nlisten: \"quic://127.0.0.1:1\"\ntun:\n  enabled: false\nruntime:\n  status_socket: \"{}\"\n",
            secret.expose(),
            socket.display()
        )
    }

    /// Runs a one-shot management stub: it accepts a single connection, reads
    /// the request header, and replies with one frame carrying `reply_body`.
    /// `reply_opcode_offset` lets a test answer with a mismatched opcode.
    #[cfg(unix)]
    async fn spawn_management_stub(
        reply_body: Vec<u8>,
        reply_opcode_offset: u8,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("daemon.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 3];
            stream.read_exact(&mut header).await.unwrap();
            let opcode = header[0] + reply_opcode_offset;
            let length = u16::try_from(reply_body.len()).unwrap();
            let mut reply = vec![opcode, 0, (length >> 8) as u8, (length & 0xff) as u8];
            reply.extend_from_slice(&reply_body);
            stream.write_all(&reply).await.unwrap();
        });
        (directory, socket, server)
    }

    /// Joins the one-shot stub with a deadline so a missing daemon connection
    /// fails the test instead of hanging it.
    #[cfg(unix)]
    async fn join_management_stub(server: tokio::task::JoinHandle<()>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("management stub was not contacted")
            .expect("management stub panicked");
    }

    #[cfg(unix)]
    fn stub_status_snapshot() -> status::Status {
        status::Status {
            node: "node".into(),
            node_identity: None,
            links: Vec::new(),
            circuits: Vec::new(),
            flow_count: 0,
            topology_nodes: 1,
            topology_generation: 1,
            supervised_tasks: 0,
            shutting_down: false,
            last_shutdown_error: None,
            circuit_traffic: Default::default(),
            acl_rejections: Default::default(),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn routes_socket_target_reports_connection_errors() {
        let directory = tempfile::tempdir().unwrap();
        assert!(
            run_command(Cmd::Routes {
                target: DaemonTargetArgs {
                    config: None,
                    socket: Some(directory.path().join("missing.sock")),
                    node: None,
                },
            })
            .await
            .is_err()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn topology_config_target_requires_a_reachable_daemon() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("missing.sock");
        let config = directory.path().join("node.yaml");
        std::fs::write(&config, config_yaml_with_status_socket(&socket)).unwrap();
        let error = run_command(Cmd::Topology {
            target: DaemonTargetArgs {
                config: Some(config),
                socket: None,
                node: None,
            },
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("requesting topology"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn status_and_routes_config_targets_prefer_the_live_daemon_reply() {
        let snapshot = stub_status_snapshot();
        let (directory, socket, server) =
            spawn_management_stub(status::encode_status(&snapshot).unwrap(), 0).await;
        let config = directory.path().join("node.yaml");
        std::fs::write(&config, config_yaml_with_status_socket(&socket)).unwrap();
        run_command(Cmd::Status {
            target: DaemonTargetArgs {
                config: Some(config.clone()),
                socket: None,
                node: None,
            },
        })
        .await
        .unwrap();
        join_management_stub(server).await;

        let routes = vec![status::RouteStatus {
            selector: "10.0.0.0/8".into(),
            entries: 1,
            candidates: vec!["node".into()],
        }];
        let (_routes_directory, socket, server) =
            spawn_management_stub(status::encode_routes(&routes).unwrap(), 0).await;
        std::fs::write(&config, config_yaml_with_status_socket(&socket)).unwrap();
        run_command(Cmd::Routes {
            target: DaemonTargetArgs {
                config: Some(config),
                socket: None,
                node: None,
            },
        })
        .await
        .unwrap();
        join_management_stub(server).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn topology_config_target_prints_the_dot_graph_and_rejects_malformed_replies() {
        let mut writer = crate::wire::Writer::new();
        writer.string("digraph topology {}").unwrap();
        let (directory, socket, server) = spawn_management_stub(writer.finish(), 0).await;
        let config = directory.path().join("node.yaml");
        std::fs::write(&config, config_yaml_with_status_socket(&socket)).unwrap();
        run_command(Cmd::Topology {
            target: DaemonTargetArgs {
                config: Some(config),
                socket: None,
                node: None,
            },
        })
        .await
        .unwrap();
        join_management_stub(server).await;

        // A reply with trailing bytes after the dot string fails strict
        // decoding on the socket target path.
        let mut writer = crate::wire::Writer::new();
        writer.string("digraph {}").unwrap();
        let mut body = writer.finish();
        body.push(0);
        let (_malformed_directory, malformed_socket, server) = spawn_management_stub(body, 0).await;
        assert!(
            run_command(Cmd::Topology {
                target: DaemonTargetArgs {
                    config: None,
                    socket: Some(malformed_socket),
                    node: None,
                },
            })
            .await
            .is_err()
        );
        join_management_stub(server).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pcap_writes_the_capture_and_reports_output_write_failures() {
        let capture = b"\xd4\xc3\xb2\xa1 fake pcap bytes".to_vec();
        let (directory, socket, server) = spawn_management_stub(capture.clone(), 0).await;
        let output = directory.path().join("capture.pcap");
        run_command(Cmd::Pcap {
            target: DaemonTargetArgs {
                config: None,
                socket: Some(socket),
                node: None,
            },
            output: output.clone(),
        })
        .await
        .unwrap();
        join_management_stub(server).await;
        assert_eq!(std::fs::read(&output).unwrap(), capture);

        // A reachable daemon with an unwritable output path must surface the
        // write failure after the successful capture request.
        let (_second_directory, socket, server) = spawn_management_stub(Vec::new(), 0).await;
        let missing_output = directory.path().join("missing").join("capture.pcap");
        assert!(
            run_command(Cmd::Pcap {
                target: DaemonTargetArgs {
                    config: None,
                    socket: Some(socket),
                    node: None,
                },
                output: missing_output,
            })
            .await
            .is_err()
        );
        join_management_stub(server).await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn status_socket_target_rejects_replies_with_a_mismatched_opcode() {
        let (_directory, socket, server) = spawn_management_stub(b"ignored".to_vec(), 1).await;
        assert!(
            run_command(Cmd::Status {
                target: DaemonTargetArgs {
                    config: None,
                    socket: Some(socket),
                    node: None,
                },
            })
            .await
            .is_err()
        );
        join_management_stub(server).await;
    }

    #[test]
    fn explicit_socket_target_does_not_touch_the_filesystem() {
        let target = resolve_daemon_target(DaemonTargetArgs {
            config: None,
            socket: Some(PathBuf::from("/run/tinect.sock")),
            node: None,
        })
        .unwrap();
        assert!(matches!(target, DaemonTarget::Socket(path) if path == "/run/tinect.sock"));
        assert!(
            resolve_daemon_target(DaemonTargetArgs {
                config: None,
                socket: Some(PathBuf::from("/run/tinect.sock")),
                node: Some("edge".into()),
            })
            .is_err()
        );
    }

    #[test]
    fn daemon_socket_discovery_reports_missing_directory_and_multiple_sockets() {
        let missing = tempfile::tempdir().unwrap().path().join("missing");
        assert!(discover_daemon_socket_in(&missing).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::net::UnixListener;
            let directory = tempfile::tempdir().unwrap();
            let _first = UnixListener::bind(directory.path().join("a.sock")).unwrap();
            let _second = UnixListener::bind(directory.path().join("b.sock")).unwrap();
            let error = discover_daemon_socket_in(directory.path()).unwrap_err();
            assert!(error.to_string().contains("multiple daemon sockets"));
        }
    }

    #[test]
    fn management_replies_decode_by_command_and_reject_unknown_or_trailing_data() {
        let status = status::Status {
            node: "edge".into(),
            node_identity: None,
            links: Vec::new(),
            circuits: Vec::new(),
            flow_count: 0,
            topology_nodes: 1,
            topology_generation: 2,
            supervised_tasks: 0,
            shutting_down: false,
            last_shutdown_error: None,
            circuit_traffic: Default::default(),
            acl_rejections: Default::default(),
        };
        let encoded_status = status::encode_status(&status).unwrap();
        let rendered = decode_daemon_reply("status\n", &encoded_status).unwrap();
        assert!(rendered.contains("\"node\": \"edge\""));

        let routes = vec![status::RouteStatus {
            selector: "10.0.0.0/8".into(),
            entries: 1,
            candidates: vec!["edge".into()],
        }];
        let encoded_routes = status::encode_routes(&routes).unwrap();
        assert!(
            decode_daemon_reply("routes", &encoded_routes)
                .unwrap()
                .contains("10.0.0.0/8")
        );

        let mut writer = crate::wire::Writer::new();
        writer.string("digraph topology {}").unwrap();
        let topology = writer.finish();
        assert_eq!(
            decode_daemon_reply("topology", &topology).unwrap(),
            "digraph topology {}"
        );
        assert!(decode_daemon_reply("unknown", &[]).is_err());
        let mut trailing = topology;
        trailing.push(1);
        assert!(decode_topology_reply(&trailing).is_err());
    }

    #[test]
    fn static_state_is_side_effect_free_and_preserves_node_identity() {
        let config = crate::test_support::minimal_config();
        let state = static_state(&config);
        assert_eq!(state.status.node, "a");
        assert!(state.status.links.is_empty());
        assert!(state.routes.is_empty());
    }
}
