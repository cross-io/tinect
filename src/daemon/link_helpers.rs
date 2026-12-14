use super::support::mark_current_link;
use crate::{
    carrier,
    config::LinkHealthConfig,
    daemon::runtime::{LinkRegistry, SharedDaemonState},
    dataplane,
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

pub(crate) fn outbound_bind_address(listener: SocketAddr, remote: SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        SocketAddr::new(
            if listener.is_ipv4() {
                listener.ip()
            } else {
                Ipv4Addr::UNSPECIFIED.into()
            },
            0,
        )
    } else {
        SocketAddr::new(
            if listener.is_ipv6() {
                listener.ip()
            } else {
                Ipv6Addr::UNSPECIFIED.into()
            },
            0,
        )
    }
}

/// Delay retries without allowing an unavailable peer to create a connection
/// storm. The first failures use a short convergence window, then the
/// configured interval becomes the base for exponential backoff. A
/// successfully authenticated Link resets the streak.
pub(crate) fn reconnect_delay(base_secs: u64, failure_streak: u32) -> std::time::Duration {
    const MAX_RECONNECT_DELAY_SECS: u64 = 5;
    let delay = match failure_streak {
        0 => std::time::Duration::ZERO,
        1 => std::time::Duration::from_millis(100),
        2 => std::time::Duration::from_millis(250),
        3 => std::time::Duration::from_millis(500),
        streak => {
            let exponent = streak.saturating_sub(4).min(63);
            let multiplier = 1u64.checked_shl(exponent).unwrap_or(u64::MAX);
            std::time::Duration::from_secs(
                base_secs
                    .saturating_mul(multiplier)
                    .min(MAX_RECONNECT_DELAY_SECS),
            )
        }
    };
    delay.min(std::time::Duration::from_secs(MAX_RECONNECT_DELAY_SECS))
}

pub(crate) fn reconnect_jitter_seed(peer: &str, endpoint: &str) -> u64 {
    peer.bytes()
        .chain([0xff])
        .chain(endpoint.bytes())
        .fold(0xcbf29ce484222325, |hash, byte| {
            hash.wrapping_mul(0x100000001b3)
                .wrapping_add(u64::from(byte))
        })
}

pub(crate) fn reconnect_delay_with_jitter(
    base_secs: u64,
    failure_streak: u32,
    seed: u64,
) -> std::time::Duration {
    let delay = reconnect_delay(base_secs, failure_streak);
    if delay.is_zero() {
        return delay;
    }
    let spread = (delay.as_millis() / 10).max(1);
    let range = spread.saturating_mul(2).saturating_add(1);
    let mixed = seed.wrapping_add(u64::from(failure_streak).wrapping_mul(0x9e3779b97f4a7c15));
    let offset = (u128::from(mixed % u64::try_from(range).unwrap_or(u64::MAX))) as i128
        - i128::try_from(spread).unwrap_or(i128::MAX);
    let millis = (delay.as_millis() as i128 + offset).max(1) as u64;
    std::time::Duration::from_millis(millis)
}

/// Bounds DNS resolution, transport setup, and the authenticated hello so a
/// broken carrier cannot strand the reconnect supervisor in one attempt.
pub(crate) fn outbound_attempt_timeout(_health: &LinkHealthConfig) -> std::time::Duration {
    // A carrier handshake must not occupy the reconnect supervisor for the
    // full idle timeout.  In particular, a lost raw fake-TCP/QUIC handshake
    // otherwise leaves the peer unavailable for several seconds before the
    // supervisor can make a fresh attempt.  Config validation guarantees
    // `idle_timeout_secs > keepalive_secs >= 1`, so the previous
    // `(idle + 5).clamp(1, 5)` expression was constant 5s for every valid
    // configuration; keep that explicit cap and the parameter for call-site
    // stability in case the policy ever becomes configurable.
    std::time::Duration::from_secs(5)
}

/// Install one authenticated QUIC Link per peer. A newly authenticated Link
/// always supersedes the registered instance. This is deliberate: after a
/// peer crash its old QUIC connection can remain idle until its timeout, and
/// retaining it merely because its random LinkId sorts first would reject the
/// peer's recovery connection. The displaced connection is closed after
/// releasing the registry lock; its instance-scoped cleanup cannot affect the
/// replacement.
pub(crate) async fn register_link(links: &LinkRegistry, candidate: Arc<carrier::Link>) -> bool {
    let replaced = {
        let mut registered = links.lock();
        match registered.get(&candidate.peer) {
            Some(current) => {
                let previous = current.clone();
                registered.insert(candidate.peer.clone(), candidate);
                Some(previous)
            }
            None => {
                registered.insert(candidate.peer.clone(), candidate);
                None
            }
        }
    };
    if let Some(link) = replaced {
        link.close("superseded QUIC link");
    }
    true
}

pub(crate) async fn remove_link_if_current(
    links: &LinkRegistry,
    state: &SharedDaemonState,
    peer: &str,
    instance: u64,
    opens: &dataplane::CircuitOpenManager,
) {
    let removed = {
        let mut registered = links.lock();
        if registered
            .get(peer)
            .is_some_and(|current| current.instance() == instance)
        {
            registered.remove(peer);
            true
        } else {
            false
        }
    };
    if removed {
        mark_current_link(
            state,
            links,
            peer,
            instance,
            false,
            Some("QUIC connection closed".into()),
            opens,
        )
        .await;
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_delay_is_bounded_exponential_backoff() {
        assert_eq!(reconnect_delay(2, 0), std::time::Duration::ZERO);
        assert_eq!(reconnect_delay(2, 1), std::time::Duration::from_millis(100));
        assert_eq!(reconnect_delay(2, 2), std::time::Duration::from_millis(250));
        assert_eq!(reconnect_delay(2, 3), std::time::Duration::from_millis(500));
        assert_eq!(reconnect_delay(2, 4).as_secs(), 2);
        assert_eq!(reconnect_delay(2, 7).as_secs(), 5);
        assert_eq!(reconnect_delay(2, 8).as_secs(), 5);
        assert_eq!(reconnect_delay(2, 9).as_secs(), 5);
        assert_eq!(reconnect_delay(30, u32::MAX).as_secs(), 5);
    }

    #[test]
    fn reconnect_jitter_stays_within_ten_percent_and_is_deterministic() {
        for streak in 1..=12 {
            let base = reconnect_delay(2, streak);
            let jittered = reconnect_delay_with_jitter(2, streak, 42);
            let spread = (base.as_millis() / 10).max(1);
            let lower = base.as_millis().saturating_sub(spread);
            let upper = base.as_millis().saturating_add(spread);
            assert!((lower..=upper).contains(&jittered.as_millis()));
            assert_eq!(jittered, reconnect_delay_with_jitter(2, streak, 42));
            assert!(jittered >= std::time::Duration::from_millis(1));
        }
        assert_ne!(
            reconnect_delay_with_jitter(2, 4, 1),
            reconnect_delay_with_jitter(2, 4, 2)
        );
        assert_ne!(
            reconnect_jitter_seed("edge-a", "quic://127.0.0.1:1"),
            reconnect_jitter_seed("edge-b", "quic://127.0.0.1:1")
        );
    }

    #[test]
    fn outbound_attempt_timeout_bounds_a_stalled_handshake() {
        let health = LinkHealthConfig {
            keepalive_secs: 10,
            idle_timeout_secs: 35,
            reconnect_interval_secs: 2,
        };
        assert_eq!(outbound_attempt_timeout(&health).as_secs(), 5);

        let zero = LinkHealthConfig {
            keepalive_secs: 1,
            idle_timeout_secs: 0,
            reconnect_interval_secs: 1,
        };
        assert_eq!(outbound_attempt_timeout(&zero).as_secs(), 5);
    }

    #[test]
    fn outbound_bind_address_matches_resolved_remote_family() {
        let ipv4_listener: SocketAddr = "192.0.2.10:4433".parse().unwrap();
        let ipv6_listener: SocketAddr = "[2001:db8::10]:4433".parse().unwrap();
        let ipv4_remote: SocketAddr = "198.51.100.20:4434".parse().unwrap();
        let ipv6_remote: SocketAddr = "[2001:db8::20]:4434".parse().unwrap();

        assert_eq!(
            outbound_bind_address(ipv4_listener, ipv4_remote),
            "192.0.2.10:0".parse().unwrap()
        );
        assert_eq!(
            outbound_bind_address(ipv4_listener, ipv6_remote),
            "[::]:0".parse().unwrap()
        );
        assert_eq!(
            outbound_bind_address(ipv6_listener, ipv4_remote),
            "0.0.0.0:0".parse().unwrap()
        );
        assert_eq!(
            outbound_bind_address(ipv6_listener, ipv6_remote),
            "[2001:db8::10]:0".parse().unwrap()
        );
    }

    #[tokio::test]
    async fn outbound_endpoint_uses_a_fresh_ephemeral_port() {
        let health = LinkHealthConfig {
            keepalive_secs: 10,
            idle_timeout_secs: 35,
            reconnect_interval_secs: 2,
        };
        let (listener, _) = carrier::endpoint_with_options_and_bare(
            crate::config::CarrierProtocol::Quic,
            "127.0.0.1:0".parse().unwrap(),
            &health,
            None,
            None,
            Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
        )
        .unwrap();
        let listener_addr = listener.local_addr().unwrap();
        let listener_port = listener_addr.port();
        assert_ne!(listener_port, 0);

        let (outbound, _) = carrier::endpoint_with_options_and_bare(
            crate::config::CarrierProtocol::Quic,
            outbound_bind_address(listener_addr, "198.51.100.20:4433".parse().unwrap()),
            &health,
            None,
            None,
            Some(crate::config::DEFAULT_FAKE_TCP_RESET_KEY.as_bytes()),
        )
        .unwrap();
        let outbound_port = outbound.local_addr().unwrap().port();
        assert_ne!(outbound_port, 0);
        assert_ne!(outbound_port, listener_port);
        assert_eq!(listener.local_addr().unwrap().port(), listener_port);

        listener.close(0u32.into(), b"test complete");
        outbound.close(0u32.into(), b"test complete");
    }
}
