//! Operator-provided nftables interval sets that mirror the healthy overlay
//! route prefixes.

use super::netlink::{NetfilterSocket, NetlinkMessage, Reply, invalid};
use super::nft::{INET, IpFamily, c_string, delete_nft_tables, nft_error, send_nft_batch};
use crate::config::{NftHealthySetTarget, NftHealthySetTargets};
use crate::platform::PlatformError;
use ipnet::IpNet;
use nftnl::nftnl_sys::{self as sys, libc};
use nftnl::{Batch, MsgType, ProtoFamily, Table};
use std::collections::{BTreeSet, HashSet};
use std::ffi::{CStr, c_int, c_void};
use std::io;
use std::ops::ControlFlow;
use std::ptr::NonNull;

/// The nftables key of a set of `family` addresses: nftables' TYPE_IPADDR
/// (7) or TYPE_IP6ADDR (8) datatype and the address length in bytes.
fn set_key(family: IpFamily) -> (u32, u32) {
    match family {
        IpFamily::V4 => (7, 4),
        IpFamily::V6 => (8, 16),
    }
}

/// A libnftnl object type that kernel replies can be parsed into.
trait LibnftnlObject {
    const ALLOC: unsafe extern "C" fn() -> *mut Self;
    const FREE: unsafe extern "C" fn(*const Self);
    const PARSE: unsafe extern "C" fn(*const libc::nlmsghdr, *mut Self) -> c_int;
}

impl LibnftnlObject for sys::nftnl_table {
    const ALLOC: unsafe extern "C" fn() -> *mut Self = sys::nftnl_table_alloc;
    const FREE: unsafe extern "C" fn(*const Self) = sys::nftnl_table_free;
    const PARSE: unsafe extern "C" fn(*const libc::nlmsghdr, *mut Self) -> c_int =
        sys::nftnl_table_nlmsg_parse;
}

impl LibnftnlObject for sys::nftnl_set {
    const ALLOC: unsafe extern "C" fn() -> *mut Self = sys::nftnl_set_alloc;
    const FREE: unsafe extern "C" fn(*const Self) = sys::nftnl_set_free;
    const PARSE: unsafe extern "C" fn(*const libc::nlmsghdr, *mut Self) -> c_int =
        sys::nftnl_set_nlmsg_parse;
}

/// An owned libnftnl object, freed on drop.
struct NftObject<T: LibnftnlObject>(NonNull<T>);

type NftTable = NftObject<sys::nftnl_table>;
type NftSet = NftObject<sys::nftnl_set>;

impl<T: LibnftnlObject> NftObject<T> {
    fn new() -> io::Result<Self> {
        NonNull::new(unsafe { (T::ALLOC)() })
            .map(Self)
            .ok_or_else(|| io::ErrorKind::OutOfMemory.into())
    }

    fn parse(message: &NetlinkMessage<'_>) -> io::Result<Self> {
        let object = Self::new()?;
        if unsafe { (T::PARSE)(message.header(), object.as_ptr()) } < 0 {
            return Err(invalid("libnftnl rejected an nftables reply"));
        }
        Ok(object)
    }

    fn as_ptr(&self) -> *mut T {
        self.0.as_ptr()
    }
}

impl<T: LibnftnlObject> Drop for NftObject<T> {
    fn drop(&mut self) {
        unsafe { (T::FREE)(self.as_ptr()) };
    }
}

impl NftTable {
    fn is_inet(&self, name: &CStr) -> bool {
        unsafe {
            let family = sys::nftnl_table_get_u32(self.as_ptr(), sys::NFTNL_TABLE_FAMILY as u16);
            let found = sys::nftnl_table_get_str(self.as_ptr(), sys::NFTNL_TABLE_NAME as u16);
            family == ProtoFamily::Inet as u32 && !found.is_null() && CStr::from_ptr(found) == name
        }
    }
}

impl NftSet {
    /// The table and name that identify the set to queries and element
    /// messages.
    fn identity(target: &NftHealthySetTarget) -> Result<Self, PlatformError> {
        let table = c_string(&target.table, "nft table")?;
        let name = c_string(&target.name, "nft set")?;
        let set = Self::new().map_err(nft_error)?;
        unsafe {
            sys::nftnl_set_set_u32(
                set.as_ptr(),
                sys::NFTNL_SET_FAMILY as u16,
                ProtoFamily::Inet as u32,
            );
            sys::nftnl_set_set_str(set.as_ptr(), sys::NFTNL_SET_TABLE as u16, table.as_ptr());
            sys::nftnl_set_set_str(set.as_ptr(), sys::NFTNL_SET_NAME as u16, name.as_ptr());
        }
        Ok(set)
    }

    /// The full definition of an interval set of `family` addresses.
    fn definition(target: &NftHealthySetTarget, family: IpFamily) -> Result<Self, PlatformError> {
        let set = Self::identity(target)?;
        let (key_type, key_len) = set_key(family);
        // Match nftnl's named-set builder. The kernel accepts a zero
        // identifier for a named set, but requires the attribute to be
        // present in this netlink creation path. Element messages identify
        // the set by table and name and reject an NFTA_SET_ID attribute, so
        // they use the bare identity.
        for (attribute, value) in [
            (sys::NFTNL_SET_ID, 0),
            (sys::NFTNL_SET_FLAGS, libc::NFT_SET_INTERVAL as u32),
            (sys::NFTNL_SET_KEY_TYPE, key_type),
            (sys::NFTNL_SET_KEY_LEN, key_len),
        ] {
            unsafe { sys::nftnl_set_set_u32(set.as_ptr(), attribute as u16, value) };
        }
        Ok(set)
    }

    fn holds_intervals_of(&self, family: IpFamily) -> bool {
        let get = |attribute: sys::nftnl_set_attr| unsafe {
            sys::nftnl_set_get_u32(self.as_ptr(), attribute as u16)
        };
        (get(sys::NFTNL_SET_KEY_TYPE), get(sys::NFTNL_SET_KEY_LEN)) == set_key(family)
            && get(sys::NFTNL_SET_FLAGS) & libc::NFT_SET_INTERVAL as u32 != 0
    }

    fn add_element(&mut self, key: &[u8], interval_end: bool) -> Result<(), PlatformError> {
        let element = NonNull::new(unsafe { sys::nftnl_set_elem_alloc() })
            .ok_or_else(|| nft_error("libnftnl failed to allocate a set element"))?;
        unsafe {
            sys::nftnl_set_elem_set(
                element.as_ptr(),
                sys::NFTNL_SET_ELEM_KEY as u16,
                key.as_ptr().cast(),
                key.len() as u32,
            );
            if interval_end {
                sys::nftnl_set_elem_set_u32(
                    element.as_ptr(),
                    sys::NFTNL_SET_ELEM_FLAGS as u16,
                    libc::NFT_SET_ELEM_INTERVAL_END as u32,
                );
            }
            // The set takes ownership of the element.
            sys::nftnl_set_elem_add(self.as_ptr(), element.as_ptr());
        }
        Ok(())
    }
}

/// Writes the header of an nftables message about the inet family.
unsafe fn nft_header(
    buffer: *mut c_void,
    sequence: u32,
    kind: c_int,
    flags: c_int,
) -> *mut libc::nlmsghdr {
    unsafe {
        sys::nftnl_nlmsg_build_hdr(
            buffer.cast(),
            kind as u16,
            ProtoFamily::Inet as u16,
            flags as u16,
            sequence,
        )
    }
}

unsafe impl nftnl::NlMsg for NftSet {
    unsafe fn write(&self, buffer: *mut c_void, sequence: u32, message: MsgType) {
        let (kind, flags) = match message {
            // libnftnl uses APPEND for NEWSET.  EXCL is rejected by some
            // kernels for named nft set updates even when the set does not
            // exist yet.
            MsgType::Add => (
                libc::NFT_MSG_NEWSET,
                libc::NLM_F_CREATE | libc::NLM_F_APPEND | libc::NLM_F_ACK,
            ),
            MsgType::Del => (libc::NFT_MSG_DELSET, libc::NLM_F_ACK),
        };
        unsafe {
            let header = nft_header(buffer, sequence, kind, flags);
            sys::nftnl_set_nlmsg_build_payload(header, self.as_ptr());
        }
    }
}

/// Interval elements of a healthy set, or a flush of all of them.
struct NftElements {
    set: NftSet,
    flush: bool,
}

impl NftElements {
    fn new(target: &NftHealthySetTarget, prefixes: &[IpNet]) -> Result<Self, PlatformError> {
        let mut set = NftSet::identity(target)?;
        for prefix in prefixes {
            let (start, end) = interval_bounds(prefix);
            set.add_element(&start, false)?;
            // A whole-family interval wraps its end around to its start, and
            // the start element alone then covers the address space.
            if start != end {
                set.add_element(&end, true)?;
            }
        }
        Ok(Self { set, flush: false })
    }

    fn flush(target: &NftHealthySetTarget) -> Result<Self, PlatformError> {
        Ok(Self {
            set: NftSet::identity(target)?,
            flush: true,
        })
    }
}

unsafe impl nftnl::NlMsg for NftElements {
    unsafe fn write(&self, buffer: *mut c_void, sequence: u32, message: MsgType) {
        let (kind, flags) = match message {
            MsgType::Add => (
                libc::NFT_MSG_NEWSETELEM,
                libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK,
            ),
            MsgType::Del if self.flush => (
                libc::NFT_MSG_DELSETELEM,
                libc::NLM_F_ROOT | libc::NLM_F_MATCH | libc::NLM_F_ACK,
            ),
            MsgType::Del => (libc::NFT_MSG_DELSETELEM, libc::NLM_F_ACK),
        };
        unsafe {
            let header = nft_header(buffer, sequence, kind, flags);
            sys::nftnl_set_elems_nlmsg_build_payload(header, self.set.as_ptr());
        }
    }
}

/// The `[start, end)` interval of `prefix` as nft set keys. The exclusive
/// end of an interval reaching the top of the address space wraps to zero.
fn interval_bounds(prefix: &IpNet) -> (Vec<u8>, Vec<u8>) {
    match prefix {
        IpNet::V4(prefix) => (
            prefix.network().octets().to_vec(),
            u32::from(prefix.broadcast())
                .wrapping_add(1)
                .to_be_bytes()
                .to_vec(),
        ),
        IpNet::V6(prefix) => (
            prefix.network().octets().to_vec(),
            u128::from(prefix.broadcast())
                .wrapping_add(1)
                .to_be_bytes()
                .to_vec(),
        ),
    }
}

/// Sends one inet-family nftables GET request, about `set` if given, and
/// passes each `reply_kind` message of the answer to `on_reply`.
fn nft_query<T>(
    kind: c_int,
    flags: c_int,
    set: Option<&NftSet>,
    reply_kind: c_int,
    mut on_reply: impl FnMut(&NetlinkMessage<'_>) -> io::Result<ControlFlow<T>>,
) -> Result<Reply<T>, PlatformError> {
    let mut socket = NetfilterSocket::open().map_err(nft_error)?;
    // `u32` storage keeps the header aligned for libmnl.
    let mut buffer = vec![0_u32; nftnl::nft_nlmsg_maxsize() as usize / 4];
    let request = unsafe {
        let header = nft_header(
            buffer.as_mut_ptr().cast(),
            socket.next_sequence(),
            kind,
            flags,
        );
        if let Some(set) = set {
            sys::nftnl_set_nlmsg_build_payload(header, set.as_ptr());
        }
        std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), (*header).nlmsg_len as usize)
    };
    let reply_kind = ((libc::NFNL_SUBSYS_NFTABLES << 8) | reply_kind) as u16;
    socket
        .exchange(request, |message| {
            if message.kind() == reply_kind {
                on_reply(message)
            } else {
                Ok(ControlFlow::Continue(()))
            }
        })
        .map_err(nft_error)
}

/// Creates the inet table of `target` unless it exists. The operator owns
/// it, so an existing table is used as it is.
fn ensure_table(target: &NftHealthySetTarget) -> Result<(), PlatformError> {
    let name = c_string(&target.table, "nft table")?;
    let reply = nft_query(
        libc::NFT_MSG_GETTABLE,
        libc::NLM_F_DUMP | libc::NLM_F_ACK,
        None,
        libc::NFT_MSG_NEWTABLE,
        |message| {
            Ok(if NftTable::parse(message)?.is_inet(&name) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        },
    )?;
    match reply {
        Reply::Stopped(()) => Ok(()),
        Reply::Ended(0 | libc::ENOENT) => {
            let mut batch = Batch::new();
            batch.add(&Table::new(&name, ProtoFamily::Inet), MsgType::Add);
            send_nft_batch(batch.finalize()).map_err(|error| {
                PlatformError::Command(format!("creating nft table {}: {error}", target.table))
            })
        }
        Reply::Ended(errno) => Err(PlatformError::Command(format!(
            "querying nft table {} failed with errno {errno}",
            target.table
        ))),
    }
}

/// The kernel's definition of the set `target`, if it exists.
fn query_set(target: &NftHealthySetTarget) -> Result<Option<NftSet>, PlatformError> {
    let reply = nft_query(
        libc::NFT_MSG_GETSET,
        libc::NLM_F_ACK,
        Some(&NftSet::identity(target)?),
        libc::NFT_MSG_NEWSET,
        |message| NftSet::parse(message).map(ControlFlow::Break),
    )?;
    match reply {
        Reply::Stopped(set) => Ok(Some(set)),
        Reply::Ended(0 | libc::ENOENT) => Ok(None),
        Reply::Ended(errno) => Err(PlatformError::Command(format!(
            "querying nft set {}:{} failed with errno {errno}",
            target.table, target.name
        ))),
    }
}

fn canonicalize_prefixes(prefixes: &HashSet<IpNet>) -> HashSet<IpNet> {
    prefixes
        .iter()
        .copied()
        .filter(|prefix| {
            !prefixes.iter().any(|container| {
                container.prefix_len() < prefix.prefix_len()
                    && container.contains(&prefix.network())
            })
        })
        .collect()
}

struct PrefixSetDelta {
    desired: HashSet<IpNet>,
    add: Vec<IpNet>,
    remove: Vec<IpNet>,
}

fn prefix_set_delta(committed: &HashSet<IpNet>, desired: &HashSet<IpNet>) -> PrefixSetDelta {
    let desired = canonicalize_prefixes(desired);
    let add = desired.difference(committed).copied().collect::<Vec<_>>();
    let remove = committed.difference(&desired).copied().collect::<Vec<_>>();
    PrefixSetDelta {
        desired,
        add,
        remove,
    }
}

pub struct HealthyRouteSetManager {
    sets: Vec<HealthySet>,
    destroy_set: bool,
    destroy_table: bool,
}

/// A configured healthy set and the prefixes last committed to it.
struct HealthySet {
    target: NftHealthySetTarget,
    family: IpFamily,
    committed: HashSet<IpNet>,
}

impl HealthySet {
    /// The change that brings this set to the `desired` prefixes of its
    /// family.
    fn delta(&self, desired: &HashSet<IpNet>) -> PrefixSetDelta {
        let desired = desired
            .iter()
            .copied()
            .filter(|prefix| IpFamily::of(prefix.addr()) == self.family)
            .collect();
        prefix_set_delta(&self.committed, &desired)
    }
}

impl HealthyRouteSetManager {
    pub fn open(targets: NftHealthySetTargets) -> Result<Option<Self>, PlatformError> {
        if targets.v4.is_none() && targets.v6.is_none() {
            return Ok(None);
        }
        let mut manager = Self::new(targets);
        manager.initialize()?;
        Ok(Some(manager))
    }

    fn new(targets: NftHealthySetTargets) -> Self {
        let NftHealthySetTargets {
            v4,
            v6,
            destroy_set,
            destroy_table,
        } = targets;
        let sets = [(v4, IpFamily::V4), (v6, IpFamily::V6)]
            .into_iter()
            .filter_map(|(target, family)| {
                Some(HealthySet {
                    target: target?,
                    family,
                    committed: HashSet::new(),
                })
            })
            .collect();
        Self {
            sets,
            destroy_set,
            destroy_table,
        }
    }

    fn clear_all_elements(&mut self) -> Result<(), PlatformError> {
        let mut batch = Batch::new();
        for set in &self.sets {
            batch.add(&NftElements::flush(&set.target)?, MsgType::Del);
        }
        send_nft_batch(batch.finalize())?;
        for set in &mut self.sets {
            set.committed.clear();
        }
        Ok(())
    }

    fn initialize(&mut self) -> Result<(), PlatformError> {
        let mut missing = Vec::new();
        for set in &self.sets {
            ensure_table(&set.target)?;
            match query_set(&set.target)? {
                None => missing.push(NftSet::definition(&set.target, set.family)?),
                Some(existing) if existing.holds_intervals_of(set.family) => {}
                Some(_) => {
                    return Err(PlatformError::Command(format!(
                        "nft set {}:{} has incompatible type or flags",
                        set.target.table, set.target.name
                    )));
                }
            }
        }
        if !missing.is_empty() {
            let mut batch = Batch::new();
            for set in &missing {
                batch.add(set, MsgType::Add);
            }
            send_nft_batch(batch.finalize()).map_err(|error| {
                PlatformError::Command(format!("creating healthy nft set: {error}"))
            })?;
        }
        // Startup is a full refresh boundary: do not carry stale elements
        // across daemon lifetimes. The current health snapshot is reconciled
        // by the caller after initialization completes.
        self.clear_all_elements()
    }

    pub fn reconcile(&mut self, desired: &HashSet<IpNet>) -> Result<(), PlatformError> {
        let mut batch = Batch::new();
        let mut deltas = Vec::with_capacity(self.sets.len());
        for set in &self.sets {
            let delta = set.delta(desired);
            if !delta.remove.is_empty() {
                batch.add(&NftElements::new(&set.target, &delta.remove)?, MsgType::Del);
            }
            if !delta.add.is_empty() {
                batch.add(&NftElements::new(&set.target, &delta.add)?, MsgType::Add);
            }
            deltas.push(delta);
        }
        if deltas
            .iter()
            .all(|delta| delta.add.is_empty() && delta.remove.is_empty())
        {
            return Ok(());
        }
        send_nft_batch(batch.finalize())?;
        for (set, delta) in self.sets.iter_mut().zip(deltas) {
            set.committed = delta.desired;
        }
        Ok(())
    }
}

impl Drop for HealthyRouteSetManager {
    fn drop(&mut self) {
        if self.clear_all_elements().is_err() {
            tracing::warn!("failed to clear healthy nft set elements during shutdown");
            return;
        }
        if self.destroy_set {
            let mut batch = Batch::new();
            for set in &self.sets {
                if let Ok(definition) = NftSet::definition(&set.target, set.family) {
                    batch.add(&definition, MsgType::Del);
                }
            }
            if let Err(error) = send_nft_batch(batch.finalize()) {
                tracing::warn!(error = %error, "failed to delete configured healthy nft set");
            }
        }
        if self.destroy_table {
            let tables = self
                .sets
                .iter()
                .map(|set| set.target.table.as_str())
                .collect::<BTreeSet<_>>();
            for table in tables {
                if let Err(error) = delete_nft_tables(table, &INET) {
                    tracing::warn!(error = %error, "failed to delete configured nft table");
                }
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::super::nft::{RuleExt, add_base_chain, batch_digest};
    use super::*;
    use crate::platform::effective_uid;
    use nftnl::{ChainType, Hook, Rule};
    use std::net::Ipv4Addr;

    #[test]
    fn interval_bounds_use_exclusive_endpoints_and_wrap_at_the_limit() {
        let v4: IpNet = "192.168.191.1/32".parse().unwrap();
        let (v4_start, v4_end) = interval_bounds(&v4);
        assert_eq!(v4_start, [192, 168, 191, 1]);
        assert_eq!(v4_end, [192, 168, 191, 2]);

        let v4_max: IpNet = "255.255.255.255/32".parse().unwrap();
        let (v4_max_start, v4_max_end) = interval_bounds(&v4_max);
        assert_eq!(v4_max_start, [255, 255, 255, 255]);
        assert_eq!(v4_max_end, [0, 0, 0, 0]);

        let v4_all: IpNet = "0.0.0.0/0".parse().unwrap();
        let (v4_all_start, v4_all_end) = interval_bounds(&v4_all);
        assert_eq!(v4_all_start, [0, 0, 0, 0]);
        assert_eq!(v4_all_end, [0, 0, 0, 0]);

        let v6: IpNet = "2001:db8::1/128".parse().unwrap();
        let (v6_start, v6_end) = interval_bounds(&v6);
        assert_eq!(
            v6_start,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,]
        );
        assert_eq!(
            v6_end,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,]
        );

        let v6_all: IpNet = "::/0".parse().unwrap();
        let (v6_all_start, v6_all_end) = interval_bounds(&v6_all);
        assert_eq!(v6_all_start, [0; 16]);
        assert_eq!(v6_all_end, [0; 16]);

        let v6_max: IpNet = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
            .parse()
            .unwrap();
        let (v6_max_start, v6_max_end) = interval_bounds(&v6_max);
        assert_eq!(v6_max_start, [0xff; 16]);
        assert_eq!(v6_max_end, [0; 16]);
    }

    #[test]
    fn canonicalize_prefixes_removes_nested_members() {
        let prefixes = [
            "0.0.0.0/0",
            "192.168.191.1/32",
            "192.168.191.20/32",
            "2001:db8::/32",
            "2001:db8::1/128",
        ]
        .into_iter()
        .map(|prefix| prefix.parse().unwrap())
        .collect::<HashSet<IpNet>>();

        assert_eq!(
            canonicalize_prefixes(&prefixes),
            ["0.0.0.0/0", "2001:db8::/32"]
                .into_iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect::<HashSet<IpNet>>()
        );
    }

    #[test]
    fn canonicalize_prefixes_keeps_sibling_members() {
        let prefixes = ["192.0.2.0/25", "192.0.2.128/25"]
            .into_iter()
            .map(|prefix| prefix.parse().unwrap())
            .collect::<HashSet<IpNet>>();

        assert_eq!(canonicalize_prefixes(&prefixes), prefixes);
    }

    #[test]
    fn prefix_set_delta_handles_nested_prefix_lifecycle() {
        let set = |prefixes: &[&str]| {
            prefixes
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect::<HashSet<IpNet>>()
        };
        let empty = set(&[]);
        let default_and_specific = set(&["0.0.0.0/0", "192.168.191.1/32"]);
        let specific_only = set(&["192.168.191.1/32"]);

        let first = prefix_set_delta(&empty, &default_and_specific);
        assert_eq!(first.desired, set(&["0.0.0.0/0"]));
        assert_eq!(
            first.add.into_iter().collect::<HashSet<_>>(),
            set(&["0.0.0.0/0"])
        );
        assert!(first.remove.is_empty());

        let unchanged = prefix_set_delta(&first.desired, &set(&["0.0.0.0/0"]));
        assert!(unchanged.add.is_empty());
        assert!(unchanged.remove.is_empty());

        let specific = prefix_set_delta(&first.desired, &specific_only);
        assert_eq!(specific.desired, specific_only);
        assert_eq!(
            specific.add.into_iter().collect::<HashSet<_>>(),
            specific_only
        );
        assert_eq!(
            specific.remove.into_iter().collect::<HashSet<_>>(),
            set(&["0.0.0.0/0"])
        );

        let cleared = prefix_set_delta(&specific.desired, &empty);
        assert!(cleared.desired.is_empty());
        assert!(cleared.add.is_empty());
        assert_eq!(
            cleared.remove.into_iter().collect::<HashSet<_>>(),
            specific_only
        );
    }

    #[test]
    fn healthy_set_messages_reject_nul_in_identifiers_before_kernel_io() {
        for target in [("bad\0table", "healthy"), ("router", "bad\0name")] {
            let target = NftHealthySetTarget {
                table: target.0.into(),
                name: target.1.into(),
            };
            assert!(NftSet::definition(&target, IpFamily::V4).is_err());
            assert!(NftElements::new(&target, &[]).is_err());
            assert!(NftElements::flush(&target).is_err());
        }
    }

    #[test]
    fn healthy_set_messages_are_pinned_to_their_netlink_transactions() {
        let v4 = NftHealthySetTarget {
            table: "router".into(),
            name: "healthy_v4".into(),
        };
        let v6 = NftHealthySetTarget {
            table: "router".into(),
            name: "healthy_v6".into(),
        };
        let mut sets = Batch::new();
        for message in [MsgType::Add, MsgType::Del] {
            sets.add(&NftSet::definition(&v4, IpFamily::V4).unwrap(), message);
            sets.add(&NftSet::definition(&v6, IpFamily::V6).unwrap(), message);
        }
        assert_eq!(
            batch_digest(sets),
            "9293095b01ae99755f7625000ed2666e81a0868b22f8295ae11b6e7dba74bb37"
        );

        // Whole-family and top-of-space prefixes wrap their interval end, so
        // the first has no end element and the second ends at zero.
        let prefixes = |prefixes: &[&str]| {
            prefixes
                .iter()
                .map(|prefix| prefix.parse().unwrap())
                .collect::<Vec<IpNet>>()
        };
        let v4_prefixes = prefixes(&[
            "192.0.2.0/24",
            "192.0.2.1/32",
            "0.0.0.0/0",
            "255.255.255.255/32",
        ]);
        let v6_prefixes = prefixes(&[
            "2001:db8::/32",
            "::/0",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ]);
        let mut elements = Batch::new();
        for (target, prefixes) in [(&v4, &v4_prefixes), (&v6, &v6_prefixes)] {
            let changes = NftElements::new(target, prefixes).unwrap();
            elements.add(&changes, MsgType::Del);
            elements.add(&changes, MsgType::Add);
        }
        elements.add(&NftElements::flush(&v4).unwrap(), MsgType::Del);
        elements.add(&NftElements::flush(&v6).unwrap(), MsgType::Del);
        assert_eq!(
            batch_digest(elements),
            "6119c6d8a6b52e53602125e77217b8b40d7542878a4c362f36d2c2e6d02f258b"
        );
    }

    #[test]
    fn healthy_set_manager_without_targets_is_a_noop() {
        assert!(
            HealthyRouteSetManager::open(NftHealthySetTargets::default())
                .unwrap()
                .is_none()
        );
        let mut manager = HealthyRouteSetManager::new(NftHealthySetTargets::default());
        manager.reconcile(&HashSet::new()).unwrap();
    }

    #[test]
    fn healthy_set_manager_open_propagates_netlink_errors_without_privileges() {
        if effective_uid() == 0 {
            return;
        }
        let targets = NftHealthySetTargets {
            v4: Some(NftHealthySetTarget {
                table: "tinect_cov_open".into(),
                name: "v4".into(),
            }),
            ..NftHealthySetTargets::default()
        };
        let result = HealthyRouteSetManager::open(targets);
        assert!(matches!(result, Err(PlatformError::Command(_))));
    }

    #[test]
    fn healthy_set_manager_drop_tolerates_netlink_failures() {
        // The named table does not exist, so every teardown batch fails; Drop
        // must log and continue instead of panicking. This is safe as root:
        // deleting absent sets and tables changes no host state.
        let manager = HealthyRouteSetManager::new(NftHealthySetTargets {
            v4: Some(NftHealthySetTarget {
                table: "tinect_cov_drop".into(),
                name: "v4".into(),
            }),
            v6: Some(NftHealthySetTarget {
                table: "tinect_cov_drop".into(),
                name: "v6".into(),
            }),
            destroy_set: true,
            destroy_table: true,
        });
        drop(manager);
    }

    #[test]
    fn nft_set_query_reports_an_absent_set_or_privilege_error() {
        // The query never mutates kernel state, so it is safe at any
        // privilege level: without CAP_NET_ADMIN the kernel answers EPERM,
        // and with privileges the absent set reports as missing.
        let target = NftHealthySetTarget {
            table: "tinect_cov_query".into(),
            name: "v4".into(),
        };
        match query_set(&target) {
            Ok(metadata) => assert!(metadata.is_none()),
            Err(error) => assert!(matches!(error, PlatformError::Command(_))),
        }
    }

    #[test]
    fn ensure_nft_table_fails_without_netlink_privileges() {
        if effective_uid() == 0 {
            // With privileges the missing table would be created on the host;
            // only the unprivileged failure path is exercised here.
            return;
        }
        let target = NftHealthySetTarget {
            table: "tinect_cov_ensure".into(),
            name: "v4".into(),
        };
        let error = ensure_table(&target).unwrap_err();
        assert!(matches!(error, PlatformError::Command(_)));
    }

    #[test]
    fn healthy_set_manager_rejects_existing_sets_with_incompatible_types() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let target = NftHealthySetTarget {
            table: "tinect_cov_mixed".into(),
            name: "mixed".into(),
        };
        let v4_owner = HealthyRouteSetManager::open(NftHealthySetTargets {
            v4: Some(target.clone()),
            ..NftHealthySetTargets::default()
        })
        .unwrap()
        .unwrap();
        // The same set viewed as an IPv6 target has the wrong key type.
        let error = HealthyRouteSetManager::open(NftHealthySetTargets {
            v6: Some(target.clone()),
            ..NftHealthySetTargets::default()
        })
        .err()
        .unwrap();
        assert!(error.to_string().contains("incompatible"));
        let cleanup = HealthyRouteSetManager::open(NftHealthySetTargets {
            v4: Some(target),
            destroy_set: true,
            destroy_table: true,
            ..NftHealthySetTargets::default()
        })
        .unwrap()
        .unwrap();
        drop(cleanup);
        drop(v4_owner);
    }

    #[test]
    fn healthy_set_manager_reconciles_and_destroys_kernel_sets() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let targets = NftHealthySetTargets {
            v4: Some(NftHealthySetTarget {
                table: "tinect_cov_healthy".into(),
                name: "v4".into(),
            }),
            v6: Some(NftHealthySetTarget {
                table: "tinect_cov_healthy".into(),
                name: "v6".into(),
            }),
            destroy_set: true,
            destroy_table: true,
        };
        let mut manager = HealthyRouteSetManager::open(targets).unwrap().unwrap();
        let initial = HashSet::from([
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ]);
        manager.reconcile(&initial).unwrap();
        manager.reconcile(&initial).unwrap();
        let changed = HashSet::from(["192.0.2.1/32".parse().unwrap()]);
        manager.reconcile(&changed).unwrap();
    }

    #[test]
    fn healthy_set_manager_reopens_and_reads_existing_kernel_sets() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let targets = NftHealthySetTargets {
            v4: Some(NftHealthySetTarget {
                table: "tinect_cov_reopen".into(),
                name: "v4".into(),
            }),
            v6: Some(NftHealthySetTarget {
                table: "tinect_cov_reopen".into(),
                name: "v6".into(),
            }),
            destroy_set: false,
            destroy_table: false,
        };
        {
            let mut manager = HealthyRouteSetManager::open(targets.clone())
                .unwrap()
                .unwrap();
            manager
                .reconcile(&HashSet::from(["192.0.2.0/24".parse().unwrap()]))
                .unwrap();
        }
        // Reopening adopts the set created by the first manager instead of
        // rebuilding it.
        {
            let mut reopened = HealthyRouteSetManager::open(targets.clone())
                .unwrap()
                .unwrap();
            reopened
                .reconcile(&HashSet::from([
                    "192.0.2.0/24".parse().unwrap(),
                    "2001:db8::/32".parse().unwrap(),
                ]))
                .unwrap();
            reopened.reconcile(&HashSet::new()).unwrap();
        }
        // Destroy the owned sets and tables so the namespace leaves no state.
        let cleanup = HealthyRouteSetManager::open(NftHealthySetTargets {
            destroy_set: true,
            destroy_table: true,
            ..targets
        })
        .unwrap()
        .unwrap();
        drop(cleanup);
    }

    #[test]
    fn ensure_nft_table_parses_existing_tables_before_deciding() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let first = NftHealthySetTarget {
            table: "tinect_cov_exist".into(),
            name: "v4".into(),
        };
        ensure_table(&first).unwrap();
        // The second pass parses the dumped table and matches it by name.
        ensure_table(&first).unwrap();
        // A dumped table with a different name is parsed and skipped before
        // the missing one is created.
        let second = NftHealthySetTarget {
            table: "tinect_cov_other".into(),
            name: "v4".into(),
        };
        ensure_table(&second).unwrap();
        delete_nft_tables("tinect_cov_exist", &INET).unwrap();
        delete_nft_tables("tinect_cov_other", &INET).unwrap();
    }

    #[test]
    fn nft_kernel_rejects_overlong_table_and_set_names() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let long = "a".repeat(300);
        let error = ensure_table(&NftHealthySetTarget {
            table: long.clone(),
            name: "v4".into(),
        })
        .unwrap_err();
        assert!(error.to_string().contains("creating nft table"));

        let error = HealthyRouteSetManager::open(NftHealthySetTargets {
            v4: Some(NftHealthySetTarget {
                table: "tinect_cov_long".into(),
                name: long,
            }),
            ..NftHealthySetTargets::default()
        })
        .err()
        .unwrap();
        // The kernel rejects the overlong set name already when the set is
        // queried, before the creation batch is ever sent.
        assert!(error.to_string().contains("querying nft set"));
        // The table created before the failed query must not linger.
        delete_nft_tables("tinect_cov_long", &INET).unwrap();
    }

    #[test]
    fn healthy_set_drop_tolerates_a_set_still_referenced_by_a_rule() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let target = NftHealthySetTarget {
            table: "tinect_cov_busy".into(),
            name: "v4".into(),
        };
        let manager = HealthyRouteSetManager::open(NftHealthySetTargets {
            v4: Some(target.clone()),
            ..NftHealthySetTargets::default()
        })
        .unwrap()
        .unwrap();
        // destroy_set is disabled, so the set survives this drop.
        drop(manager);

        // Reference the set from a rule so the kernel rejects its deletion.
        let table = Table::new(c"tinect_cov_busy", ProtoFamily::Inet);
        let mut batch = Batch::new();
        batch.add(&table, MsgType::Add);
        let chain = add_base_chain(&mut batch, &table, c"input", Hook::In, 0, ChainType::Filter);
        let set = nftnl::set::Set::<Ipv4Addr>::new(c"v4", 1, &table, ProtoFamily::Inet);
        let rule = Rule::new(&chain)
            .with(&nftnl::nft_expr!(payload ipv4 daddr))
            .with(&nftnl::nft_expr!(lookup & set));
        batch.add(&rule, MsgType::Add);
        send_nft_batch(batch.finalize()).unwrap();

        // The element flush succeeds, the busy set deletion fails and is
        // logged, and the table deletion removes the rule, chain and set.
        let teardown = HealthyRouteSetManager::new(NftHealthySetTargets {
            v4: Some(target.clone()),
            destroy_set: true,
            destroy_table: true,
            ..NftHealthySetTargets::default()
        });
        drop(teardown);
        assert!(query_set(&target).unwrap().is_none());
    }

    #[test]
    fn healthy_set_elements_reach_the_kernel_and_startup_clears_them() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let target = NftHealthySetTarget {
            table: "tinect_cov_elems".into(),
            name: "v4".into(),
        };
        let targets = NftHealthySetTargets {
            v4: Some(target.clone()),
            v6: None,
            destroy_set: true,
            destroy_table: true,
        };
        let prefix: IpNet = "192.0.2.0/24".parse().unwrap();
        // Adding an element that is already present fails with EEXIST, so
        // this reveals whether the kernel set holds `prefix`.
        let add = || {
            let mut batch = Batch::new();
            batch.add(&NftElements::new(&target, &[prefix]).unwrap(), MsgType::Add);
            send_nft_batch(batch.finalize())
        };
        let mut manager = HealthyRouteSetManager::open(NftHealthySetTargets {
            destroy_set: false,
            destroy_table: false,
            ..targets.clone()
        })
        .unwrap()
        .unwrap();
        manager.reconcile(&HashSet::from([prefix])).unwrap();
        assert!(add().is_err(), "reconcile must install the element");
        // A crash skips Drop and leaves the element behind.
        std::mem::forget(manager);

        let manager = HealthyRouteSetManager::open(targets).unwrap().unwrap();
        add().expect("startup must clear stale elements");
        drop(manager);
        assert!(query_set(&target).unwrap().is_none());
    }
}
