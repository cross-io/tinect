//! nftables plumbing shared by the daemon-owned rulesets: the transport, the
//! owned-table protocol, rule-building helpers, and the expressions nftnl
//! does not expose.

use crate::platform::PlatformError;
use ipnet::IpNet;
use nftnl::expr::{Bitwise, Cmp, CmpOp, Expression, Masquerade, Meta, Payload, ToSlice};
use nftnl::nftnl_sys::{self as sys, libc};
use nftnl::{Batch, Chain, ChainType, Hook, MsgType, Policy, ProtoFamily, Rule, Table, nft_expr};
use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::NonNull;

/// Send a finalized libnftnl transaction to NETLINK_NETFILTER and validate
/// every ACK.  No `nft` executable or textual ruleset parser is involved.
pub(super) fn send_nft_batch(batch: nftnl::FinalizedBatch) -> Result<(), PlatformError> {
    let socket = mnl::Socket::new(mnl::Bus::Netfilter).map_err(nft_error)?;
    let port_id = socket.portid();
    socket.send_all(&batch).map_err(nft_error)?;
    let mut buffer = vec![0; nftnl::nft_nlmsg_maxsize() as usize];
    let mut sequences = batch.sequence_numbers();
    while !sequences.is_empty() {
        for message in socket.recv(&mut buffer).map_err(nft_error)? {
            let message = message.map_err(nft_error)?;
            let sequence = sequences
                .next()
                .ok_or_else(|| PlatformError::Command("unexpected nf_tables ACK".into()))?;
            mnl::cb_run(message, sequence, port_id).map_err(nft_error)?;
        }
    }
    Ok(())
}

pub(super) fn nft_error(error: impl std::fmt::Display) -> PlatformError {
    PlatformError::Command(format!("nftables: {error}"))
}

/// Families of a table owned once per IP family.
pub(super) const IP_FAMILIES: [ProtoFamily; 2] = [ProtoFamily::Ipv4, ProtoFamily::Ipv6];
/// Family of a table that serves both IP families.
pub(super) const INET: [ProtoFamily; 1] = [ProtoFamily::Inet];

/// A NUL-terminated copy of `value`; `what` names it in the error.
pub(super) fn c_string(value: &str, what: &str) -> Result<CString, PlatformError> {
    CString::new(value).map_err(|_| PlatformError::Command(format!("{what} contains a NUL byte")))
}

/// Builds a transaction that atomically replaces the daemon-owned table
/// `name` in each of `families` with the chains and rules `build` adds to
/// the fresh, empty tables.
///
/// `add`, `delete`, `add` is the standard nftables replace idiom: the first
/// `add` is a no-op for an existing table, so the `delete` never fails with
/// ENOENT, and the kernel commits the whole batch at once.  A table left by
/// a crashed predecessor is therefore replaced rather than appended to, and
/// no packet observes the table missing.
pub(super) fn replace_owned_tables<const N: usize>(
    name: &str,
    families: [ProtoFamily; N],
    build: impl FnOnce(&mut Batch, &[Table; N]) -> Result<(), PlatformError>,
) -> Result<Batch, PlatformError> {
    let name = c_string(name, "nft table name")?;
    let mut batch = Batch::new();
    let tables = families.map(|family| {
        let table = Table::new(&name, family);
        for message in [MsgType::Add, MsgType::Del, MsgType::Add] {
            batch.add(&table, message);
        }
        table
    });
    build(&mut batch, &tables)?;
    Ok(batch)
}

/// A daemon-owned table: one name, present in each of a fixed set of
/// families. Only Tinect writes to it, so it is replaced and deleted whole.
#[derive(Debug)]
pub struct OwnedTables {
    name: String,
    families: &'static [ProtoFamily],
}

impl OwnedTables {
    pub(super) fn new(name: String, families: &'static [ProtoFamily]) -> Self {
        Self { name, families }
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Commits an install transaction built by [`replace_owned_tables`].
    ///
    /// A rejected transaction changes nothing, so a table left by a crashed
    /// predecessor would keep its stale rules alive while no rollback state
    /// owns it yet.  Any build or commit failure therefore deletes the owned
    /// tables best-effort before returning the original error.
    pub(super) fn install(
        self,
        batch: Result<Batch, PlatformError>,
    ) -> Result<Self, PlatformError> {
        match batch.and_then(|batch| send_nft_batch(batch.finalize())) {
            Ok(()) => Ok(self),
            Err(error) => {
                let _ = self.delete();
                Err(error)
            }
        }
    }

    pub(super) fn delete(&self) -> Result<(), PlatformError> {
        delete_nft_tables(&self.name, self.families)
    }
}

/// Deletes table `name` from each family, attempting every family even after
/// a failure so one missing table cannot strand the others.
pub(super) fn delete_nft_tables(name: &str, families: &[ProtoFamily]) -> Result<(), PlatformError> {
    let name = c_string(name, "nft table name")?;
    families
        .iter()
        .map(|&family| {
            let mut batch = Batch::new();
            batch.add(&Table::new(&name, family), MsgType::Del);
            send_nft_batch(batch.finalize())
        })
        .fold(Ok(()), Result::and)
}

/// Adds a base chain whose policy accepts: Tinect chains only ever add
/// exceptions, marks, or NAT, and must not drop what they do not match.
pub(super) fn add_base_chain<'a>(
    batch: &mut Batch,
    table: &'a Table,
    name: &CStr,
    hook: Hook,
    priority: i32,
    kind: ChainType,
) -> Chain<'a> {
    let mut chain = Chain::new(name, table);
    chain.set_hook(hook, priority);
    chain.set_type(kind);
    chain.set_policy(Policy::Accept);
    batch.add(&chain, MsgType::Add);
    chain
}

/// An IP family as nftables' `meta nfproto` sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    pub(super) const ALL: [Self; 2] = [Self::V4, Self::V6];

    pub(super) fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }

    pub(super) fn nfproto(self) -> u8 {
        match self {
            Self::V4 => libc::NFPROTO_IPV4 as u8,
            Self::V6 => libc::NFPROTO_IPV6 as u8,
        }
    }
}

/// Expression sequences shared by the daemon-owned rulesets. Each method
/// appends its expressions in evaluation order.
pub(super) trait RuleExt: Sized {
    fn with(self, expression: &impl Expression) -> Self;

    /// `meta <key> <op> <value>`
    fn meta(self, key: Meta, op: CmpOp, value: impl ToSlice) -> Self {
        self.with(&key).with(&Cmp::new(op, value))
    }

    /// `<ip|ip6> saddr == address`
    fn source_is(self, address: IpAddr) -> Self {
        self.with(&source_address(IpFamily::of(address)))
            .with(&Cmp::new(CmpOp::Eq, address))
    }

    /// `<ip|ip6> saddr & netmask == network`
    fn source_in(self, prefix: IpNet) -> Self {
        let unspecified = match prefix {
            IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpNet::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        self.with(&source_address(IpFamily::of(prefix.addr())))
            .with(&Bitwise::new(prefix.netmask(), unspecified))
            .with(&Cmp::new(CmpOp::Eq, prefix.network()))
    }

    /// `oifname != interface masquerade`
    fn masquerade_unless_into(self, interface: &CStr) -> Self {
        self.meta(Meta::OifName, CmpOp::Neq, interface)
            .with(&Masquerade)
    }
}

impl RuleExt for Rule<'_> {
    fn with(mut self, expression: &impl Expression) -> Self {
        self.add_expr(expression);
        self
    }
}

fn source_address(family: IpFamily) -> Payload {
    match family {
        IpFamily::V4 => nft_expr!(payload ipv4 saddr),
        IpFamily::V6 => nft_expr!(payload ipv6 saddr),
    }
}

/// `payload write` of register 1 to the network header, which nftnl does not
/// expose. `checksum` is an optional `(type, offset)` checksum update.
pub(super) struct NftPayloadStore {
    pub(super) offset: u32,
    pub(super) length: u32,
    pub(super) checksum: Option<(u32, u32)>,
}

impl Expression for NftPayloadStore {
    fn to_expr(&self, _rule: &Rule) -> NonNull<sys::nftnl_expr> {
        let expression = raw_expression(c"payload");
        let set = |attribute, value| {
            // SAFETY: `expression` is a live payload expression.
            unsafe { sys::nftnl_expr_set_u32(expression.as_ptr(), attribute as u16, value) }
        };
        set(
            sys::NFTNL_EXPR_PAYLOAD_BASE,
            libc::NFT_PAYLOAD_NETWORK_HEADER as u32,
        );
        set(sys::NFTNL_EXPR_PAYLOAD_OFFSET, self.offset);
        set(sys::NFTNL_EXPR_PAYLOAD_LEN, self.length);
        set(sys::NFTNL_EXPR_PAYLOAD_SREG, libc::NFT_REG_1 as u32);
        if let Some((checksum_type, checksum_offset)) = self.checksum {
            set(sys::NFTNL_EXPR_PAYLOAD_CSUM_TYPE, checksum_type);
            set(sys::NFTNL_EXPR_PAYLOAD_CSUM_OFFSET, checksum_offset);
        }
        expression
    }
}

/// `ct original zone set` from register 1. nftnl does not expose the
/// zone/direction variant.
pub(super) struct NftCtOriginalZoneSet;

impl Expression for NftCtOriginalZoneSet {
    fn to_expr(&self, _rule: &Rule) -> NonNull<sys::nftnl_expr> {
        let expression = raw_expression(c"ct");
        // SAFETY: `expression` is a live ct expression.
        unsafe {
            let raw = expression.as_ptr();
            sys::nftnl_expr_set_u32(raw, sys::NFTNL_EXPR_CT_SREG as u16, libc::NFT_REG_1 as u32);
            sys::nftnl_expr_set_u32(raw, sys::NFTNL_EXPR_CT_KEY as u16, libc::NFT_CT_ZONE as u32);
            sys::nftnl_expr_set_u8(raw, sys::NFTNL_EXPR_CT_DIR as u16, 0); // IP_CT_DIR_ORIGINAL
        }
        expression
    }
}

fn raw_expression(name: &CStr) -> NonNull<sys::nftnl_expr> {
    // SAFETY: `name` is NUL-terminated; ownership of the expression passes to
    // the rule that requested it.
    NonNull::new(unsafe { sys::nftnl_expr_alloc(name.as_ptr()) })
        .expect("nftnl expression allocation")
}

/// Asserts that `batch` opens with the [`replace_owned_tables`] idiom for
/// each of `families` and carries no other table message: a crash leftover is
/// replaced in the same transaction instead of being appended to.
#[cfg(test)]
pub(super) fn assert_replaces_owned_tables(batch: Batch, families: &[ProtoFamily]) {
    let header_len = std::mem::size_of::<libc::nlmsghdr>();
    let mut messages = Vec::new();
    for page in &batch.finalize() {
        let mut offset = 0;
        while offset + header_len <= page.len() {
            let header = unsafe {
                std::ptr::read_unaligned(page[offset..].as_ptr().cast::<libc::nlmsghdr>())
            };
            if header.nlmsg_type >> 8 == libc::NFNL_SUBSYS_NFTABLES as u16 {
                // `nfgenmsg.nfgen_family` follows the netlink header.
                messages.push((header.nlmsg_type & 0xff, page[offset + header_len]));
            }
            offset += (header.nlmsg_len as usize).next_multiple_of(4);
        }
    }
    let (new, delete) = (libc::NFT_MSG_NEWTABLE as u16, libc::NFT_MSG_DELTABLE as u16);
    let replace = families
        .iter()
        .flat_map(|&family| [new, delete, new].map(|kind| (kind, family as u8)))
        .collect::<Vec<_>>();
    assert_eq!(messages[..replace.len()], replace);
    assert!(
        messages[replace.len()..]
            .iter()
            .all(|&(kind, _)| kind != new && kind != delete)
    );
}

/// SHA-256 of the transaction bytes libnftnl hands to the kernel, for
/// pinning rulesets in unprivileged tests.
#[cfg(test)]
pub(super) fn batch_digest(batch: Batch) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    for page in &batch.finalize() {
        hasher.update(page);
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
