//! Parsing and classification for carrier endpoint URLs.

use super::ConfigError;
use std::{fmt, net::SocketAddr, str::FromStr};

/// The carrier is selected exclusively by an endpoint URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierProtocol {
    Quic,
    QuicFull,
    QuicFakeTcp,
    QuicFullFakeTcp,
}

impl CarrierProtocol {
    const ALL: [Self; 4] = [
        Self::QuicFull,
        Self::Quic,
        Self::QuicFullFakeTcp,
        Self::QuicFakeTcp,
    ];

    pub fn is_bare_udp(self) -> bool {
        matches!(self, Self::Quic | Self::QuicFakeTcp)
    }

    pub fn is_fake_tcp(self) -> bool {
        matches!(self, Self::QuicFakeTcp | Self::QuicFullFakeTcp)
    }

    fn scheme(self) -> &'static str {
        match self {
            Self::Quic => "quic://",
            Self::QuicFull => "quicfull://",
            Self::QuicFakeTcp => "quic-faketcp://",
            Self::QuicFullFakeTcp => "quicfull-faketcp://",
        }
    }
}

/// Splits a carrier URL into its protocol and non-empty address.
fn split_url<'a>(value: &'a str, field: &str) -> Result<(CarrierProtocol, &'a str), ConfigError> {
    let (protocol, address) = CarrierProtocol::ALL
        .into_iter()
        .find_map(|protocol| {
            value
                .strip_prefix(protocol.scheme())
                .map(|address| (protocol, address))
        })
        .ok_or_else(|| {
            ConfigError::Invalid(format!(
                "{field} must use quicfull://, quic://, quicfull-faketcp:// or quic-faketcp://, got {value}"
            ))
        })?;
    if address.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "{field} has an empty address"
        )));
    }
    Ok((protocol, address))
}

/// A peer endpoint: a carrier and a syntactically valid `HOST:PORT` dial
/// target. Hostnames are resolved on every dial, never at load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierEndpoint {
    pub protocol: CarrierProtocol,
    pub address: String,
}

impl CarrierEndpoint {
    pub fn parse(value: &str, field: &str) -> Result<Self, ConfigError> {
        let (protocol, address) = split_url(value, field)?;
        crate::dns::validate_socket_target(address).map_err(|error| {
            ConfigError::Invalid(format!("{field} has an invalid address: {error}"))
        })?;
        Ok(Self {
            protocol,
            address: address.into(),
        })
    }
}

/// Renders the URL exactly as configured.
impl fmt::Display for CarrierEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.protocol.scheme(), self.address)
    }
}

/// The local carrier listener: a carrier and a literal socket address, whose
/// port may be zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenEndpoint {
    pub protocol: CarrierProtocol,
    pub address: SocketAddr,
}

impl FromStr for ListenEndpoint {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (protocol, address) = split_url(value, "listen")?;
        let address = address.parse().map_err(|error| {
            ConfigError::Invalid(format!("listen has an invalid QUIC address: {error}"))
        })?;
        Ok(Self { protocol, address })
    }
}

impl fmt::Display for ListenEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.protocol.scheme(), self.address)
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::{CarrierEndpoint, CarrierProtocol, ListenEndpoint};

    #[test]
    fn parses_all_supported_schemes_and_rejects_empty_addresses() {
        for (value, protocol) in [
            ("quic://127.0.0.1:1", CarrierProtocol::Quic),
            ("quicfull://127.0.0.1:1", CarrierProtocol::QuicFull),
            ("quic-faketcp://127.0.0.1:1", CarrierProtocol::QuicFakeTcp),
            (
                "quicfull-faketcp://127.0.0.1:1",
                CarrierProtocol::QuicFullFakeTcp,
            ),
        ] {
            let endpoint = CarrierEndpoint::parse(value, "endpoint").unwrap();
            assert_eq!(endpoint.protocol, protocol);
            assert_eq!(endpoint.to_string(), value);
            assert_eq!(value.parse::<ListenEndpoint>().unwrap().protocol, protocol);
        }
        assert!(CarrierEndpoint::parse("quic://", "endpoint").is_err());
        assert!("quic://".parse::<ListenEndpoint>().is_err());
    }

    #[test]
    fn peer_endpoints_accept_hostnames_but_listeners_need_literal_addresses() {
        let endpoint = CarrierEndpoint::parse("quic://peer.example:4434", "endpoint").unwrap();
        assert_eq!(endpoint.address, "peer.example:4434");
        assert!(
            "quic://peer.example:4434"
                .parse::<ListenEndpoint>()
                .is_err()
        );

        // A listener may bind an ephemeral port; a dial target may not.
        assert_eq!(
            "quic://127.0.0.1:0"
                .parse::<ListenEndpoint>()
                .unwrap()
                .address,
            "127.0.0.1:0".parse().unwrap()
        );
        assert!(CarrierEndpoint::parse("quic://127.0.0.1:0", "endpoint").is_err());
    }
}
