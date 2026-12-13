//! nftables transport and the table ownership protocol shared by every
//! daemon-owned ruleset, plus the expressions nftnl does not expose.

use super::netlink_error;
use crate::platform::PlatformError;
use std::ffi::CString;

/// Send a finalized libnftnl transaction to NETLINK_NETFILTER and validate
/// every ACK.  No `nft` executable or textual ruleset parser is involved.
pub(super) fn send_nft_batch(batch: nftnl::FinalizedBatch) -> Result<(), PlatformError> {
    let socket = mnl::Socket::new(mnl::Bus::Netfilter).map_err(netlink_error)?;
    let port_id = socket.portid();
    socket.send_all(&batch).map_err(netlink_error)?;
    let mut buffer = vec![0; nftnl::nft_nlmsg_maxsize() as usize];
    let mut sequences = batch.sequence_numbers();
    while !sequences.is_empty() {
        for message in socket.recv(&mut buffer).map_err(netlink_error)? {
            let message = message.map_err(netlink_error)?;
            let sequence = sequences
                .next()
                .ok_or_else(|| PlatformError::Command("unexpected nf_tables ACK".into()))?;
            mnl::cb_run(message, sequence, port_id).map_err(netlink_error)?;
        }
    }
    Ok(())
}

/// Starts `batch` with an atomic replacement of the daemon-owned table
/// `name` in each family and returns the fresh, empty tables for the
/// caller's chains and rules.
///
/// `add`, `delete`, `add` is the standard nftables replace idiom: the first
/// `add` is a no-op for an existing table, so the `delete` never fails with
/// ENOENT, and the kernel commits the whole batch at once.  A table left by
/// a crashed predecessor is therefore replaced rather than appended to, and
/// no packet observes the table missing.
pub(super) fn replace_owned_tables<const N: usize>(
    batch: &mut nftnl::Batch,
    name: &std::ffi::CStr,
    families: [nftnl::ProtoFamily; N],
) -> [nftnl::Table; N] {
    use nftnl::MsgType;

    families.map(|family| {
        let table = nftnl::Table::new(name, family);
        for message in [MsgType::Add, MsgType::Del, MsgType::Add] {
            batch.add(&table, message);
        }
        table
    })
}

/// Commits an install batch built on [`replace_owned_tables`].
///
/// A rejected transaction changes nothing, so a table left by a crashed
/// predecessor would keep its stale rules alive while no rollback state
/// owns it yet.  Any build or commit failure therefore deletes the owned
/// tables best-effort before returning the original error.
pub(super) fn commit_owned_tables(
    name: &str,
    families: &[nftnl::ProtoFamily],
    batch: Result<nftnl::Batch, PlatformError>,
) -> Result<(), PlatformError> {
    let result = batch.and_then(|batch| send_nft_batch(batch.finalize()));
    if result.is_err() {
        let _ = delete_nft_tables(name, families);
    }
    result
}

/// Deletes table `name` from each family, attempting every family even after
/// a failure so one missing table cannot strand the others.
pub(super) fn delete_nft_tables(
    name: &str,
    families: &[nftnl::ProtoFamily],
) -> Result<(), PlatformError> {
    let name = CString::new(name)
        .map_err(|_| PlatformError::Command("nft table name contains a NUL byte".into()))?;
    families
        .iter()
        .map(|&family| {
            let mut batch = nftnl::Batch::new();
            batch.add(
                &nftnl::Table::new(name.as_c_str(), family),
                nftnl::MsgType::Del,
            );
            send_nft_batch(batch.finalize())
        })
        .fold(Ok(()), Result::and)
}

pub(super) struct NftPayloadStore {
    offset: u32,
    length: u32,
    checksum: Option<(u32, u32)>,
}

impl NftPayloadStore {
    pub(super) fn network(offset: u32, length: u32, checksum: Option<(u32, u32)>) -> Self {
        Self {
            offset,
            length,
            checksum,
        }
    }
}

impl nftnl::expr::Expression for NftPayloadStore {
    fn to_expr(&self, _rule: &nftnl::Rule) -> std::ptr::NonNull<nftnl::nftnl_sys::nftnl_expr> {
        let expression = unsafe { nftnl::nftnl_sys::nftnl_expr_alloc(c"payload".as_ptr()) };
        let expression = std::ptr::NonNull::new(expression).expect("nftnl payload allocation");
        unsafe {
            let expression = expression.as_ptr();
            nftnl::nftnl_sys::nftnl_expr_set_u32(
                expression,
                nftnl::nftnl_sys::NFTNL_EXPR_PAYLOAD_BASE as u16,
                nftnl::nftnl_sys::libc::NFT_PAYLOAD_NETWORK_HEADER as u32,
            );
            nftnl::nftnl_sys::nftnl_expr_set_u32(
                expression,
                nftnl::nftnl_sys::NFTNL_EXPR_PAYLOAD_OFFSET as u16,
                self.offset,
            );
            nftnl::nftnl_sys::nftnl_expr_set_u32(
                expression,
                nftnl::nftnl_sys::NFTNL_EXPR_PAYLOAD_LEN as u16,
                self.length,
            );
            nftnl::nftnl_sys::nftnl_expr_set_u32(
                expression,
                nftnl::nftnl_sys::NFTNL_EXPR_PAYLOAD_SREG as u16,
                nftnl::nftnl_sys::libc::NFT_REG_1 as u32,
            );
            if let Some((checksum_type, checksum_offset)) = self.checksum {
                nftnl::nftnl_sys::nftnl_expr_set_u32(
                    expression,
                    nftnl::nftnl_sys::NFTNL_EXPR_PAYLOAD_CSUM_TYPE as u16,
                    checksum_type,
                );
                nftnl::nftnl_sys::nftnl_expr_set_u32(
                    expression,
                    nftnl::nftnl_sys::NFTNL_EXPR_PAYLOAD_CSUM_OFFSET as u16,
                    checksum_offset,
                );
            }
        }
        expression
    }
}

/// `ct original zone set reg 1`.  nftnl does not expose the zone/direction
/// variant, so use its raw expression API while retaining the safe Rule owner.
pub(super) struct NftCtOriginalZoneSet;

impl nftnl::expr::Expression for NftCtOriginalZoneSet {
    fn to_expr(&self, _rule: &nftnl::Rule) -> std::ptr::NonNull<nftnl::nftnl_sys::nftnl_expr> {
        let expression = unsafe { nftnl::nftnl_sys::nftnl_expr_alloc(c"ct".as_ptr()) };
        let expression = std::ptr::NonNull::new(expression).expect("nftnl ct allocation");
        unsafe {
            nftnl::nftnl_sys::nftnl_expr_set_u32(
                expression.as_ptr(),
                nftnl::nftnl_sys::NFTNL_EXPR_CT_SREG as u16,
                nftnl::nftnl_sys::libc::NFT_REG_1 as u32,
            );
            nftnl::nftnl_sys::nftnl_expr_set_u32(
                expression.as_ptr(),
                nftnl::nftnl_sys::NFTNL_EXPR_CT_KEY as u16,
                nftnl::nftnl_sys::libc::NFT_CT_ZONE as u32,
            );
            nftnl::nftnl_sys::nftnl_expr_set_u8(
                expression.as_ptr(),
                nftnl::nftnl_sys::NFTNL_EXPR_CT_DIR as u16,
                0, // IP_CT_DIR_ORIGINAL
            );
        }
        expression
    }
}

/// Asserts that `batch` opens with the [`replace_owned_tables`] idiom for
/// each of `families` and carries no other table message: a crash leftover is
/// replaced in the same transaction instead of being appended to.
#[cfg(test)]
pub(super) fn assert_replaces_owned_tables(batch: nftnl::Batch, families: &[nftnl::ProtoFamily]) {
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
