use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use ed25519_dalek::{Signature, SignatureError, SigningKey, Verifier, VerifyingKey};
use getrandom::{SysRng, rand_core::UnwrapErr};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fmt, fs, path::Path, str::FromStr};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid Ed25519 key: {0}")]
    InvalidKey(String),
    #[error("invalid node id: {0:?}")]
    InvalidNodeId(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// A node's wire identity: the first 16 bytes of the SHA-256 digest of its
/// Ed25519 public key. It travels as raw bytes; its text form, used only by
/// status, logs and the CLI, is 32 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; 16]);

impl NodeId {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn of(key: &VerifyingKey) -> Self {
        let digest = Sha256::digest(key.as_bytes());
        Self(std::array::from_fn(|index| digest[index]))
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for NodeId {
    type Err = IdentityError;

    /// Parses exactly the canonical text form: 32 lowercase hex digits.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || IdentityError::InvalidNodeId(text.to_owned());
        let nibble = |digit: u8| match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            _ => None,
        };
        let digits: &[u8; 32] = text.as_bytes().try_into().map_err(|_| invalid())?;
        let mut bytes = [0; 16];
        for (byte, [high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = (nibble(*high).ok_or_else(invalid)? << 4) | nibble(*low).ok_or_else(invalid)?;
        }
        Ok(Self(bytes))
    }
}

/// The local node and its configured peers, keyed by both their
/// operator-facing names and their wire identities. The daemon builds it once
/// at startup from its loaded signing key and never re-reads key material or
/// re-parses peer keys afterwards. Names stay local: they never cross the
/// network boundary and never decide authorization.
#[derive(Debug)]
pub struct NodeDirectory {
    local_name: String,
    local: NodeId,
    peers: HashMap<String, (NodeId, VerifyingKey)>,
    peer_names: HashMap<NodeId, String>,
}

impl NodeDirectory {
    pub fn new(
        local_name: &str,
        local_key: &VerifyingKey,
        peers: impl IntoIterator<Item = (String, VerifyingKey)>,
    ) -> Self {
        let peers: HashMap<_, _> = peers
            .into_iter()
            .map(|(name, key)| (name, (NodeId::of(&key), key)))
            .collect();
        let peer_names = peers
            .iter()
            .map(|(name, (identity, _))| (*identity, name.clone()))
            .collect();
        Self {
            local_name: local_name.to_owned(),
            local: NodeId::of(local_key),
            peers,
            peer_names,
        }
    }

    pub fn local(&self) -> NodeId {
        self.local
    }

    /// The wire identity of the local node or a configured peer.
    pub fn identity(&self, name: &str) -> Option<NodeId> {
        if name == self.local_name {
            return Some(self.local);
        }
        self.peers.get(name).map(|(identity, _)| *identity)
    }

    pub fn peer_key(&self, name: &str) -> Option<VerifyingKey> {
        self.peers.get(name).map(|(_, key)| *key)
    }

    pub fn peer_key_by_identity(&self, identity: &NodeId) -> Option<VerifyingKey> {
        self.peer_key(self.peer_names.get(identity)?)
    }

    /// Every configured peer: name, wire identity and key.
    pub fn peers(&self) -> impl Iterator<Item = (&str, NodeId, VerifyingKey)> {
        self.peers
            .iter()
            .map(|(name, (identity, key))| (name.as_str(), *identity, *key))
    }

    /// The operator-facing name of a wire identity, for status and logs.
    pub fn name(&self, identity: &NodeId) -> Option<&str> {
        self.peer_names
            .get(identity)
            .map(String::as_str)
            .or_else(|| (*identity == self.local).then_some(self.local_name.as_str()))
    }

    /// Renders a wire path with operator-facing names, falling back to the
    /// identity for nodes this directory does not know.
    pub fn display_path(&self, path: &[NodeId]) -> String {
        path.iter()
            .map(|identity| {
                self.name(identity)
                    .map_or_else(|| identity.to_string(), str::to_owned)
            })
            .collect::<Vec<_>>()
            .join("->")
    }
}

pub fn generate() -> SigningKey {
    SigningKey::generate(&mut UnwrapErr(SysRng))
}
pub fn encode_secret(key: &SigningKey) -> String {
    STANDARD_NO_PAD.encode(key.to_bytes())
}
pub fn decode_secret(s: &str) -> Result<SigningKey, IdentityError> {
    let bytes = STANDARD_NO_PAD
        .decode(s.trim())
        .map_err(|e| IdentityError::InvalidKey(e.to_string()))?;
    let raw: [u8; 32] = bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidKey("secret must be 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&raw))
}
pub fn encode_public(key: &VerifyingKey) -> String {
    STANDARD_NO_PAD.encode(key.to_bytes())
}
pub fn decode_public(s: &str) -> Result<VerifyingKey, IdentityError> {
    let bytes = STANDARD_NO_PAD
        .decode(s.trim())
        .map_err(|e| IdentityError::InvalidKey(e.to_string()))?;
    let raw: [u8; 32] = bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidKey("public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&raw).map_err(|e| IdentityError::InvalidKey(e.to_string()))
}
/// Reads a raw 32-byte Ed25519 public key. Bytes that are not a valid curve
/// point are rejected here rather than when a signature is checked.
pub fn read_public_key(
    input: &mut crate::wire::Reader<'_>,
) -> Result<VerifyingKey, crate::wire::Error> {
    VerifyingKey::from_bytes(&input.raw()?)
        .map_err(|_| crate::wire::Error::Invalid("Ed25519 public key"))
}

/// Verifies a signature over a protocol transcript. Every signed Tinect
/// message goes through this one function, so all share one verification
/// policy.
pub fn verify(
    key: &VerifyingKey,
    transcript: &[u8],
    signature: &Signature,
) -> Result<(), SignatureError> {
    key.verify(transcript, signature)
}

pub fn load_secret(path: impl AsRef<Path>) -> Result<SigningKey, IdentityError> {
    decode_secret(&fs::read_to_string(path)?)
}
pub fn save_secret(path: impl AsRef<Path>, key: &SigningKey) -> Result<(), IdentityError> {
    let path = path.as_ref();
    fs::write(path, format!("{}\n", encode_secret(key)))?;
    // A private key must never inherit a permissive umask.  Restrict it to
    // the owner even if the file was just created.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip() {
        let k = generate();
        assert_eq!(
            decode_secret(&encode_secret(&k)).unwrap().verifying_key(),
            k.verifying_key()
        );
    }

    #[test]
    fn node_id_text_round_trips_and_rejects_non_canonical_forms() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
        let id = NodeId::of(&key.verifying_key());
        assert_eq!(id.to_string(), "c5b940ed3f65c391965de8295fc5d25f");
        assert_eq!(format!("{id:?}"), id.to_string());
        assert_eq!(id.to_string().parse::<NodeId>().unwrap(), id);
        for invalid in [
            "",
            "c5b940ed3f65c391965de8295fc5d25",
            "c5b940ed3f65c391965de8295fc5d25f0",
            "C5B940ED3F65C391965DE8295FC5D25F",
            "+5b940ed3f65c391965de8295fc5d25f",
            "c5b940ed3f65c391965de8295fc5d2é",
        ] {
            assert!(invalid.parse::<NodeId>().is_err(), "{invalid:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn saved_secret_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("secret");
        save_secret(&path, &generate()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
