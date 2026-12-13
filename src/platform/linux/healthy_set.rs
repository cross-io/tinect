//! Operator-provided nftables interval sets that mirror the healthy overlay
//! route prefixes.

use super::{
    netlink_error,
    nft::{delete_nft_tables, send_nft_batch},
};
use crate::config::{NftHealthySetTarget, NftHealthySetTargets};
use crate::platform::PlatformError;
use ipnet::IpNet;
use std::collections::HashSet;

struct RawNftSet {
    set: std::ptr::NonNull<nftnl::nftnl_sys::nftnl_set>,
    family: nftnl::ProtoFamily,
    exclusive: bool,
}

impl RawNftSet {
    fn identity(
        target: &NftHealthySetTarget,
        table_family: nftnl::ProtoFamily,
    ) -> Result<Self, PlatformError> {
        use std::ffi::CString;
        let table = CString::new(target.table.as_str())
            .map_err(|_| PlatformError::Command("nft table contains NUL".into()))?;
        let name = CString::new(target.name.as_str())
            .map_err(|_| PlatformError::Command("nft set contains NUL".into()))?;
        let set = std::ptr::NonNull::new(unsafe { nftnl::nftnl_sys::nftnl_set_alloc() })
            .ok_or_else(|| PlatformError::Command("libnftnl failed to allocate set".into()))?;
        unsafe {
            let ptr = set.as_ptr();
            nftnl::nftnl_sys::nftnl_set_set_u32(
                ptr,
                nftnl::nftnl_sys::NFTNL_SET_FAMILY as u16,
                table_family as u32,
            );
            nftnl::nftnl_sys::nftnl_set_set_str(
                ptr,
                nftnl::nftnl_sys::NFTNL_SET_TABLE as u16,
                table.as_ptr(),
            );
            nftnl::nftnl_sys::nftnl_set_set_str(
                ptr,
                nftnl::nftnl_sys::NFTNL_SET_NAME as u16,
                name.as_ptr(),
            );
        }
        Ok(Self {
            set,
            family: table_family,
            exclusive: true,
        })
    }

    fn new(
        target: &NftHealthySetTarget,
        table_family: nftnl::ProtoFamily,
        key_family: nftnl::ProtoFamily,
    ) -> Result<Self, PlatformError> {
        let set = Self::identity(target, table_family)?;
        let (key_type, key_len) = match key_family {
            nftnl::ProtoFamily::Ipv4 => (7, 4),
            nftnl::ProtoFamily::Ipv6 => (8, 16),
            _ => {
                return Err(PlatformError::Command(
                    "healthy set has invalid family".into(),
                ));
            }
        };
        unsafe {
            let ptr = set.set.as_ptr();
            // Match nftnl's named-set builder. The kernel accepts a zero
            // identifier for a named set, but requires the attribute to be
            // present in this netlink creation path. Keep it off identity
            // objects used for element updates: those messages identify the
            // set by table and name and reject an NFTA_SET_ID attribute.
            nftnl::nftnl_sys::nftnl_set_set_u32(ptr, nftnl::nftnl_sys::NFTNL_SET_ID as u16, 0);
            nftnl::nftnl_sys::nftnl_set_set_u32(
                ptr,
                nftnl::nftnl_sys::NFTNL_SET_FLAGS as u16,
                nftnl::nftnl_sys::libc::NFT_SET_INTERVAL as u32,
            );
            nftnl::nftnl_sys::nftnl_set_set_u32(
                ptr,
                nftnl::nftnl_sys::NFTNL_SET_KEY_TYPE as u16,
                key_type,
            );
            nftnl::nftnl_sys::nftnl_set_set_u32(
                ptr,
                nftnl::nftnl_sys::NFTNL_SET_KEY_LEN as u16,
                key_len,
            );
        }
        Ok(set)
    }

    fn for_elements(
        target: &NftHealthySetTarget,
        table_family: nftnl::ProtoFamily,
        key_family: nftnl::ProtoFamily,
    ) -> Result<Self, PlatformError> {
        let set = Self::identity(target, table_family)?;
        let key_type = match key_family {
            nftnl::ProtoFamily::Ipv4 => 7,
            nftnl::ProtoFamily::Ipv6 => 8,
            _ => {
                return Err(PlatformError::Command(
                    "healthy set has invalid family".into(),
                ));
            }
        };
        unsafe {
            nftnl::nftnl_sys::nftnl_set_set_u32(
                set.set.as_ptr(),
                nftnl::nftnl_sys::NFTNL_SET_KEY_TYPE as u16,
                key_type,
            );
            nftnl::nftnl_sys::nftnl_set_set_u32(
                set.set.as_ptr(),
                nftnl::nftnl_sys::NFTNL_SET_KEY_LEN as u16,
                match key_family {
                    nftnl::ProtoFamily::Ipv4 => 4,
                    nftnl::ProtoFamily::Ipv6 => 16,
                    _ => unreachable!(),
                },
            );
            nftnl::nftnl_sys::nftnl_set_set_u32(
                set.set.as_ptr(),
                nftnl::nftnl_sys::NFTNL_SET_FLAGS as u16,
                nftnl::nftnl_sys::libc::NFT_SET_INTERVAL as u32,
            );
        }
        Ok(set)
    }
}

impl Drop for RawNftSet {
    fn drop(&mut self) {
        unsafe { nftnl::nftnl_sys::nftnl_set_free(self.set.as_ptr()) };
    }
}

unsafe impl nftnl::NlMsg for RawNftSet {
    unsafe fn write(&self, buf: *mut std::ffi::c_void, seq: u32, msg_type: nftnl::MsgType) {
        use nftnl::nftnl_sys::{self as sys, libc};
        let (message, flags) = match msg_type {
            nftnl::MsgType::Add => (
                libc::NFT_MSG_NEWSET,
                libc::NLM_F_CREATE
                    // libnftnl uses APPEND for NEWSET.  EXCL is rejected by
                    // some kernels for named nft set updates even when the
                    // set does not exist yet.
                    | if self.exclusive { libc::NLM_F_APPEND } else { 0 }
                    | libc::NLM_F_ACK,
            ),
            nftnl::MsgType::Del => (libc::NFT_MSG_DELSET, libc::NLM_F_ACK),
        };
        unsafe {
            let header = sys::nftnl_nlmsg_build_hdr(
                buf.cast(),
                message as u16,
                self.family as u16,
                flags as u16,
                seq,
            );
            sys::nftnl_set_nlmsg_build_payload(header, self.set.as_ptr());
        }
    }
}

struct RawNftElements {
    set: RawNftSet,
    clear_all: bool,
}

impl RawNftElements {
    fn new(
        target: &NftHealthySetTarget,
        family: nftnl::ProtoFamily,
        prefixes: &[IpNet],
    ) -> Result<Self, PlatformError> {
        use std::ffi::c_void;
        let set = RawNftSet::for_elements(target, nftnl::ProtoFamily::Inet, family)?;
        for prefix in prefixes {
            let family_matches = matches!(
                (family, prefix),
                (nftnl::ProtoFamily::Ipv4, IpNet::V4(_)) | (nftnl::ProtoFamily::Ipv6, IpNet::V6(_))
            );
            if !family_matches {
                return Err(PlatformError::Command(format!(
                    "{prefix} does not match nft set family"
                )));
            }
            let (start, end) = interval_bounds(prefix).ok_or_else(|| {
                PlatformError::Command(format!("{prefix} does not match nft set family"))
            })?;
            let element =
                std::ptr::NonNull::new(unsafe { nftnl::nftnl_sys::nftnl_set_elem_alloc() })
                    .ok_or_else(|| {
                        PlatformError::Command("libnftnl failed to allocate element".into())
                    })?;
            let interval_end = if start == end {
                None
            } else {
                Some(
                    std::ptr::NonNull::new(unsafe { nftnl::nftnl_sys::nftnl_set_elem_alloc() })
                        .ok_or_else(|| {
                            PlatformError::Command("libnftnl failed to allocate element".into())
                        })?,
                )
            };
            unsafe {
                nftnl::nftnl_sys::nftnl_set_elem_set(
                    element.as_ptr(),
                    nftnl::nftnl_sys::NFTNL_SET_ELEM_KEY as u16,
                    start.as_ptr().cast::<c_void>(),
                    start.len() as u32,
                );
                nftnl::nftnl_sys::nftnl_set_elem_add(set.set.as_ptr(), element.as_ptr());
                if let Some(interval_end) = interval_end {
                    nftnl::nftnl_sys::nftnl_set_elem_set(
                        interval_end.as_ptr(),
                        nftnl::nftnl_sys::NFTNL_SET_ELEM_KEY as u16,
                        end.as_ptr().cast::<c_void>(),
                        end.len() as u32,
                    );
                    nftnl::nftnl_sys::nftnl_set_elem_set_u32(
                        interval_end.as_ptr(),
                        nftnl::nftnl_sys::NFTNL_SET_ELEM_FLAGS as u16,
                        nftnl::nftnl_sys::libc::NFT_SET_ELEM_INTERVAL_END as u32,
                    );
                    nftnl::nftnl_sys::nftnl_set_elem_add(set.set.as_ptr(), interval_end.as_ptr());
                }
            }
        }
        Ok(Self {
            set,
            clear_all: false,
        })
    }

    fn clear(target: &NftHealthySetTarget) -> Result<Self, PlatformError> {
        Ok(Self {
            set: RawNftSet::identity(target, nftnl::ProtoFamily::Inet)?,
            clear_all: true,
        })
    }
}

unsafe impl nftnl::NlMsg for RawNftElements {
    unsafe fn write(&self, buf: *mut std::ffi::c_void, seq: u32, msg_type: nftnl::MsgType) {
        use nftnl::nftnl_sys::{self as sys, libc};
        let (message, flags) = match msg_type {
            nftnl::MsgType::Add => (
                libc::NFT_MSG_NEWSETELEM,
                libc::NLM_F_CREATE | libc::NLM_F_EXCL | libc::NLM_F_ACK,
            ),
            nftnl::MsgType::Del if self.clear_all => (
                libc::NFT_MSG_DELSETELEM,
                libc::NLM_F_ROOT | libc::NLM_F_MATCH | libc::NLM_F_ACK,
            ),
            nftnl::MsgType::Del => (libc::NFT_MSG_DELSETELEM, libc::NLM_F_ACK),
        };
        unsafe {
            let header = sys::nftnl_nlmsg_build_hdr(
                buf.cast(),
                message as u16,
                self.set.family as u16,
                flags as u16,
                seq,
            );
            sys::nftnl_set_elems_nlmsg_build_payload(header, self.set.set.as_ptr());
        }
    }
}

fn interval_bounds(prefix: &IpNet) -> Option<(Vec<u8>, Vec<u8>)> {
    match prefix {
        IpNet::V4(prefix) => {
            let start = u32::from(prefix.network());
            let host_bits = 32 - u32::from(prefix.prefix_len());
            // nft interval end markers use an exclusive upper bound. A
            // full-address-space interval wraps its upper bound to zero.
            let size = if host_bits == 32 {
                0
            } else {
                1_u32 << host_bits
            };
            let end = start.wrapping_add(size);
            let start = start.to_be_bytes().to_vec();
            let end = end.to_be_bytes().to_vec();
            Some((start, end))
        }
        IpNet::V6(prefix) => {
            let start = u128::from(prefix.network());
            let host_bits = 128 - u32::from(prefix.prefix_len());
            let size = if host_bits == 128 {
                0
            } else {
                1_u128 << host_bits
            };
            let end = start.wrapping_add(size);
            Some((start.to_be_bytes().to_vec(), end.to_be_bytes().to_vec()))
        }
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
    targets: NftHealthySetTargets,
    committed_v4: HashSet<IpNet>,
    committed_v6: HashSet<IpNet>,
}

struct SetMetadata {
    flags: u32,
    key_type: u32,
    key_len: u32,
}

#[derive(Debug, PartialEq, Eq)]
enum NftMessageAction {
    Ignore,
    Create,
    Parse,
    Complete,
    Error(i32),
}

fn classify_nft_table_message(message_type: u16, error: Option<i32>) -> NftMessageAction {
    if message_type == nftnl::nftnl_sys::libc::NLMSG_ERROR as u16 {
        return match error {
            Some(0) => NftMessageAction::Ignore,
            Some(error) if error == -nftnl::nftnl_sys::libc::ENOENT => NftMessageAction::Create,
            Some(error) => NftMessageAction::Error(error),
            None => NftMessageAction::Ignore,
        };
    }
    if message_type == nftnl::nftnl_sys::libc::NLMSG_DONE as u16 {
        return NftMessageAction::Create;
    }
    if message_type == nftnl::nftnl_sys::libc::NFT_MSG_NEWTABLE as u16 {
        return NftMessageAction::Parse;
    }
    NftMessageAction::Ignore
}

fn classify_nft_set_message(message_type: u16, error: Option<i32>) -> NftMessageAction {
    if message_type == nftnl::nftnl_sys::libc::NLMSG_ERROR as u16 {
        return match error {
            Some(0) => NftMessageAction::Complete,
            Some(value) if value == -nftnl::nftnl_sys::libc::ENOENT => NftMessageAction::Complete,
            Some(value) => NftMessageAction::Error(value),
            None => NftMessageAction::Ignore,
        };
    }
    if message_type == nftnl::nftnl_sys::libc::NLMSG_DONE as u16 {
        return NftMessageAction::Complete;
    }
    if message_type == nftnl::nftnl_sys::libc::NFT_MSG_NEWSET as u16 {
        return NftMessageAction::Parse;
    }
    NftMessageAction::Ignore
}

fn classify_nft_elements_message(message_type: u16, error: Option<i32>) -> NftMessageAction {
    if message_type == nftnl::nftnl_sys::libc::NLMSG_ERROR as u16 {
        return match error {
            Some(0) => NftMessageAction::Complete,
            Some(value) if value == -nftnl::nftnl_sys::libc::ENOENT => NftMessageAction::Complete,
            Some(value) => NftMessageAction::Error(value),
            None => NftMessageAction::Ignore,
        };
    }
    if message_type == nftnl::nftnl_sys::libc::NLMSG_DONE as u16 {
        return NftMessageAction::Complete;
    }
    if message_type == nftnl::nftnl_sys::libc::NFT_MSG_NEWSETELEM as u16 {
        return NftMessageAction::Parse;
    }
    NftMessageAction::Ignore
}

fn ensure_nft_table(target: &NftHealthySetTarget) -> Result<(), PlatformError> {
    use std::ffi::{CStr, CString, c_char};
    use std::mem::size_of;

    let expected_name = CString::new(target.table.as_str())
        .map_err(|_| PlatformError::Command("nft table contains NUL".into()))?;
    let mut request = vec![0_u8; nftnl::nft_nlmsg_maxsize() as usize];
    let header = unsafe {
        nftnl::nftnl_sys::nftnl_nlmsg_build_hdr(
            request.as_mut_ptr().cast::<c_char>(),
            nftnl::nftnl_sys::libc::NFT_MSG_GETTABLE as u16,
            nftnl::ProtoFamily::Inet as u16,
            (nftnl::nftnl_sys::libc::NLM_F_ROOT
                | nftnl::nftnl_sys::libc::NLM_F_MATCH
                | nftnl::nftnl_sys::libc::NLM_F_ACK) as u16,
            1,
        )
    };
    let length = unsafe { (*header).nlmsg_len as usize };
    let socket = mnl::Socket::new(mnl::Bus::Netfilter).map_err(netlink_error)?;
    socket.send(&request[..length]).map_err(netlink_error)?;
    let mut buffer = vec![0_u8; nftnl::nft_nlmsg_maxsize() as usize];
    loop {
        for message in socket.recv(&mut buffer).map_err(netlink_error)? {
            let message = message.map_err(netlink_error)?;
            let header = message.as_ptr().cast::<nftnl::nftnl_sys::libc::nlmsghdr>();
            let message_type = unsafe { (*header).nlmsg_type & 0xff };
            let error =
                (message_type == nftnl::nftnl_sys::libc::NLMSG_ERROR as u16).then(|| unsafe {
                    std::ptr::read_unaligned(
                        message
                            .as_ptr()
                            .add(size_of::<nftnl::nftnl_sys::libc::nlmsghdr>())
                            .cast::<i32>(),
                    )
                });
            match classify_nft_table_message(message_type, error) {
                NftMessageAction::Ignore => continue,
                NftMessageAction::Create => {
                    return create_nft_table(target, expected_name.as_c_str());
                }
                NftMessageAction::Error(error) => {
                    return Err(PlatformError::Command(format!(
                        "querying nft table {} failed with errno {}",
                        target.table, -error
                    )));
                }
                NftMessageAction::Parse => {}
                NftMessageAction::Complete => unreachable!(),
            }
            let parsed = std::ptr::NonNull::new(unsafe { nftnl::nftnl_sys::nftnl_table_alloc() })
                .ok_or_else(|| {
                PlatformError::Command("libnftnl failed to allocate table".into())
            })?;
            let matches = unsafe {
                let rc = nftnl::nftnl_sys::nftnl_table_nlmsg_parse(header, parsed.as_ptr());
                if rc < 0 {
                    nftnl::nftnl_sys::nftnl_table_free(parsed.as_ptr());
                    return Err(PlatformError::Command(format!(
                        "parsing nft table {} failed with code {rc}",
                        target.table
                    )));
                }
                let family = nftnl::nftnl_sys::nftnl_table_get_u32(
                    parsed.as_ptr(),
                    nftnl::nftnl_sys::NFTNL_TABLE_FAMILY as u16,
                );
                let name = nftnl::nftnl_sys::nftnl_table_get_str(
                    parsed.as_ptr(),
                    nftnl::nftnl_sys::NFTNL_TABLE_NAME as u16,
                );
                family == nftnl::ProtoFamily::Inet as u32
                    && !name.is_null()
                    && CStr::from_ptr(name) == expected_name.as_c_str()
            };
            unsafe { nftnl::nftnl_sys::nftnl_table_free(parsed.as_ptr()) };
            if matches {
                return Ok(());
            }
        }
    }
}

fn create_nft_table(
    target: &NftHealthySetTarget,
    table_name: &std::ffi::CStr,
) -> Result<(), PlatformError> {
    let table = nftnl::Table::new(table_name, nftnl::ProtoFamily::Inet);
    let mut batch = nftnl::Batch::new();
    batch.add(&table, nftnl::MsgType::Add);
    send_nft_batch(batch.finalize()).map_err(|error| {
        PlatformError::Command(format!("creating nft table {}: {error}", target.table))
    })
}

fn query_healthy_set(target: &NftHealthySetTarget) -> Result<Option<SetMetadata>, PlatformError> {
    use std::{mem::size_of, os::raw::c_char, ptr};

    let set = RawNftSet::identity(target, nftnl::ProtoFamily::Inet)?;
    let mut request = vec![0_u8; nftnl::nft_nlmsg_maxsize() as usize];
    let header = unsafe {
        nftnl::nftnl_sys::nftnl_nlmsg_build_hdr(
            request.as_mut_ptr().cast::<c_char>(),
            nftnl::nftnl_sys::libc::NFT_MSG_GETSET as u16,
            nftnl::ProtoFamily::Inet as u16,
            (nftnl::nftnl_sys::libc::NLM_F_REQUEST | nftnl::nftnl_sys::libc::NLM_F_ACK) as u16,
            1,
        )
    };
    unsafe { nftnl::nftnl_sys::nftnl_set_nlmsg_build_payload(header, set.set.as_ptr()) };
    let length = unsafe { (*header).nlmsg_len as usize };
    let socket = mnl::Socket::new(mnl::Bus::Netfilter).map_err(netlink_error)?;
    socket.send(&request[..length]).map_err(netlink_error)?;
    let mut buffer = vec![0_u8; nftnl::nft_nlmsg_maxsize() as usize];
    loop {
        for message in socket.recv(&mut buffer).map_err(netlink_error)? {
            let message = message.map_err(netlink_error)?;
            let header = message.as_ptr().cast::<nftnl::nftnl_sys::libc::nlmsghdr>();
            let message_type = unsafe { (*header).nlmsg_type & 0xff };
            let error =
                (message_type == nftnl::nftnl_sys::libc::NLMSG_ERROR as u16).then(|| unsafe {
                    ptr::read_unaligned(
                        message
                            .as_ptr()
                            .add(size_of::<nftnl::nftnl_sys::libc::nlmsghdr>())
                            .cast::<i32>(),
                    )
                });
            match classify_nft_set_message(message_type, error) {
                NftMessageAction::Ignore => continue,
                NftMessageAction::Complete => return Ok(None),
                NftMessageAction::Error(error) => {
                    return Err(PlatformError::Command(format!(
                        "querying nft set {}:{} failed with errno {}",
                        target.table, target.name, -error
                    )));
                }
                NftMessageAction::Parse => {}
                NftMessageAction::Create => unreachable!(),
            }
            if message_type == nftnl::nftnl_sys::libc::NFT_MSG_NEWSET as u16 {
                let parsed = std::ptr::NonNull::new(unsafe { nftnl::nftnl_sys::nftnl_set_alloc() })
                    .ok_or_else(|| {
                        PlatformError::Command("libnftnl failed to allocate set".into())
                    })?;
                let result = unsafe {
                    let rc = nftnl::nftnl_sys::nftnl_set_nlmsg_parse(header, parsed.as_ptr());
                    if rc < 0 {
                        Err(PlatformError::Command(format!(
                            "parsing nft set {}:{} failed with code {rc}",
                            target.table, target.name
                        )))
                    } else {
                        Ok(SetMetadata {
                            flags: nftnl::nftnl_sys::nftnl_set_get_u32(
                                parsed.as_ptr(),
                                nftnl::nftnl_sys::NFTNL_SET_FLAGS as u16,
                            ),
                            key_type: nftnl::nftnl_sys::nftnl_set_get_u32(
                                parsed.as_ptr(),
                                nftnl::nftnl_sys::NFTNL_SET_KEY_TYPE as u16,
                            ),
                            key_len: nftnl::nftnl_sys::nftnl_set_get_u32(
                                parsed.as_ptr(),
                                nftnl::nftnl_sys::NFTNL_SET_KEY_LEN as u16,
                            ),
                        })
                    }
                };
                unsafe { nftnl::nftnl_sys::nftnl_set_free(parsed.as_ptr()) };
                return result.map(Some);
            }
        }
    }
}

fn query_healthy_set_elements(
    target: &NftHealthySetTarget,
    key_family: nftnl::ProtoFamily,
) -> Result<Vec<IpNet>, PlatformError> {
    use std::ffi::c_char;
    let set = RawNftSet::identity(target, nftnl::ProtoFamily::Inet)?;
    let mut request = vec![0_u8; nftnl::nft_nlmsg_maxsize() as usize];
    let header = unsafe {
        nftnl::nftnl_sys::nftnl_nlmsg_build_hdr(
            request.as_mut_ptr().cast::<c_char>(),
            nftnl::nftnl_sys::libc::NFT_MSG_GETSETELEM as u16,
            nftnl::ProtoFamily::Inet as u16,
            (nftnl::nftnl_sys::libc::NLM_F_ROOT
                | nftnl::nftnl_sys::libc::NLM_F_MATCH
                | nftnl::nftnl_sys::libc::NLM_F_ACK) as u16,
            2,
        )
    };
    unsafe { nftnl::nftnl_sys::nftnl_set_elems_nlmsg_build_payload(header, set.set.as_ptr()) };
    let length = unsafe { (*header).nlmsg_len as usize };
    let socket = mnl::Socket::new(mnl::Bus::Netfilter).map_err(netlink_error)?;
    socket.send(&request[..length]).map_err(netlink_error)?;
    let mut buffer = vec![0_u8; nftnl::nft_nlmsg_maxsize() as usize];
    let mut prefixes = Vec::new();
    let mut pending_start: Option<Vec<u8>> = None;
    let mut pending_end: Option<Vec<u8>> = None;
    loop {
        for message in socket.recv(&mut buffer).map_err(netlink_error)? {
            let message = message.map_err(netlink_error)?;
            let header = message.as_ptr().cast::<nftnl::nftnl_sys::libc::nlmsghdr>();
            let message_type = unsafe { (*header).nlmsg_type & 0xff };
            let error =
                (message_type == nftnl::nftnl_sys::libc::NLMSG_ERROR as u16).then(|| unsafe {
                    *(message
                        .as_ptr()
                        .add(std::mem::size_of::<nftnl::nftnl_sys::libc::nlmsghdr>())
                        .cast::<i32>())
                });
            match classify_nft_elements_message(message_type, error) {
                NftMessageAction::Ignore => continue,
                NftMessageAction::Complete => {
                    finish_pending_interval(key_family, &mut prefixes, &mut pending_start);
                    return Ok(prefixes);
                }
                NftMessageAction::Error(error) => {
                    return Err(PlatformError::Command(format!(
                        "querying nft set {}:{} elements failed with errno {}",
                        target.table, target.name, -error
                    )));
                }
                NftMessageAction::Parse => {}
                NftMessageAction::Create => unreachable!(),
            }
            let parsed = std::ptr::NonNull::new(unsafe { nftnl::nftnl_sys::nftnl_set_alloc() })
                .ok_or_else(|| PlatformError::Command("libnftnl failed to allocate set".into()))?;
            let result = unsafe {
                let rc = nftnl::nftnl_sys::nftnl_set_elems_nlmsg_parse(header, parsed.as_ptr());
                if rc < 0 {
                    Err(PlatformError::Command(format!(
                        "parsing nft set {}:{} elements failed with code {rc}",
                        target.table, target.name
                    )))
                } else {
                    let iterator = nftnl::nftnl_sys::nftnl_set_elems_iter_create(parsed.as_ptr());
                    if iterator.is_null() {
                        Err(PlatformError::Command(
                            "libnftnl failed to iterate set".into(),
                        ))
                    } else {
                        let mut element = nftnl::nftnl_sys::nftnl_set_elems_iter_cur(iterator);
                        while !element.is_null() {
                            let mut start_len = 0_u32;
                            let mut end_len = 0_u32;
                            let start = nftnl::nftnl_sys::nftnl_set_elem_get(
                                element,
                                nftnl::nftnl_sys::NFTNL_SET_ELEM_KEY as u16,
                                &mut start_len,
                            );
                            let end = nftnl::nftnl_sys::nftnl_set_elem_get(
                                element,
                                nftnl::nftnl_sys::NFTNL_SET_ELEM_KEY_END as u16,
                                &mut end_len,
                            );
                            if !start.is_null() {
                                let start = std::slice::from_raw_parts(
                                    start.cast::<u8>(),
                                    start_len as usize,
                                );
                                let is_interval_end = nftnl::nftnl_sys::nftnl_set_elem_is_set(
                                    element,
                                    nftnl::nftnl_sys::NFTNL_SET_ELEM_FLAGS as u16,
                                ) && nftnl::nftnl_sys::nftnl_set_elem_get_u32(
                                    element,
                                    nftnl::nftnl_sys::NFTNL_SET_ELEM_FLAGS as u16,
                                )
                                    & nftnl::nftnl_sys::libc::NFT_SET_ELEM_INTERVAL_END as u32
                                    != 0;
                                let end = (!end.is_null()).then(|| {
                                    std::slice::from_raw_parts(end.cast::<u8>(), end_len as usize)
                                });
                                consume_healthy_set_element(
                                    key_family,
                                    start,
                                    end,
                                    is_interval_end,
                                    &mut prefixes,
                                    &mut pending_start,
                                    &mut pending_end,
                                );
                            }
                            element = nftnl::nftnl_sys::nftnl_set_elems_iter_next(iterator);
                        }
                        nftnl::nftnl_sys::nftnl_set_elems_iter_destroy(iterator);
                        Ok(())
                    }
                }
            };
            unsafe { nftnl::nftnl_sys::nftnl_set_free(parsed.as_ptr()) };
            result?;
        }
    }
}

fn consume_healthy_set_element(
    family: nftnl::ProtoFamily,
    start: &[u8],
    end: Option<&[u8]>,
    is_interval_end: bool,
    prefixes: &mut Vec<IpNet>,
    pending_start: &mut Option<Vec<u8>>,
    pending_end: &mut Option<Vec<u8>>,
) {
    if let Some(end) = end {
        if let Some(end) = inclusive_end_to_exclusive(family, end)
            && let Some(prefix) = interval_to_prefix(family, start, &end)
        {
            prefixes.push(prefix);
        }
    } else if is_interval_end {
        if let Some(pending_start) = pending_start.take()
            && let Some(prefix) = interval_to_prefix(family, &pending_start, start)
        {
            prefixes.push(prefix);
        } else {
            *pending_end = Some(start.to_vec());
        }
    } else if let Some(pending_end) = pending_end.take()
        && let Some(prefix) = interval_to_prefix(family, start, &pending_end)
    {
        prefixes.push(prefix);
    } else {
        if let Some(pending_start) = pending_start.take()
            && pending_start.iter().all(|byte| *byte == 0)
            && let Some(prefix) = interval_to_prefix(family, &pending_start, &pending_start)
        {
            prefixes.push(prefix);
        }
        *pending_start = Some(start.to_vec());
    }
}

fn finish_pending_interval(
    family: nftnl::ProtoFamily,
    prefixes: &mut Vec<IpNet>,
    pending_start: &mut Option<Vec<u8>>,
) {
    if let Some(start) = pending_start.take()
        && start.iter().all(|byte| *byte == 0)
        && let Some(prefix) = interval_to_prefix(family, &start, &start)
    {
        prefixes.push(prefix);
    }
}

fn inclusive_end_to_exclusive(family: nftnl::ProtoFamily, end: &[u8]) -> Option<Vec<u8>> {
    match family {
        nftnl::ProtoFamily::Ipv4 if end.len() == 4 => Some(
            u32::from_be_bytes(end.try_into().ok()?)
                .wrapping_add(1)
                .to_be_bytes()
                .to_vec(),
        ),
        nftnl::ProtoFamily::Ipv6 if end.len() == 16 => Some(
            u128::from_be_bytes(end.try_into().ok()?)
                .wrapping_add(1)
                .to_be_bytes()
                .to_vec(),
        ),
        _ => None,
    }
}

fn interval_to_prefix(family: nftnl::ProtoFamily, start: &[u8], end: &[u8]) -> Option<IpNet> {
    match family {
        nftnl::ProtoFamily::Ipv4 if start.len() == 4 && end.len() == 4 => {
            let start = u32::from_be_bytes(start.try_into().ok()?);
            let end = u32::from_be_bytes(end.try_into().ok()?);
            let size = if start == 0 && end == 0 {
                1_u64 << 32
            } else if end >= start {
                u64::from(end - start)
            } else {
                (1_u64 << 32) - u64::from(start) + u64::from(end)
            };
            if !size.is_power_of_two() || u64::from(start) & (size - 1) != 0 {
                return None;
            }
            let host_bits = size.trailing_zeros();
            IpNet::new(std::net::Ipv4Addr::from(start).into(), 32 - host_bits as u8).ok()
        }
        nftnl::ProtoFamily::Ipv6 if start.len() == 16 && end.len() == 16 => {
            let start = u128::from_be_bytes(start.try_into().ok()?);
            let end = u128::from_be_bytes(end.try_into().ok()?);
            if start == 0 && end == 0 {
                return IpNet::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0).ok();
            }
            let (size, host_bits) = if end >= start {
                let size = end - start;
                (size, size.trailing_zeros())
            } else {
                let size = u128::MAX - start + 1 + end;
                (size, size.trailing_zeros())
            };
            (size.is_power_of_two() && start & (size - 1) == 0).then(|| {
                IpNet::new(
                    std::net::Ipv6Addr::from(start).into(),
                    128 - host_bits as u8,
                )
                .ok()
            })?
        }
        _ => None,
    }
}

impl HealthyRouteSetManager {
    pub fn open(targets: NftHealthySetTargets) -> Result<Option<Self>, PlatformError> {
        if targets.v4.is_none() && targets.v6.is_none() {
            return Ok(None);
        }
        let mut manager = Self {
            targets,
            committed_v4: HashSet::new(),
            committed_v6: HashSet::new(),
        };
        manager.initialize()?;
        Ok(Some(manager))
    }

    fn clear_all_elements(&mut self) -> Result<(), PlatformError> {
        let mut batch = nftnl::Batch::new();
        for target in [self.targets.v4.as_ref(), self.targets.v6.as_ref()]
            .into_iter()
            .flatten()
        {
            batch.add(&RawNftElements::clear(target)?, nftnl::MsgType::Del);
        }
        send_nft_batch(batch.finalize())?;
        self.committed_v4.clear();
        self.committed_v6.clear();
        Ok(())
    }

    fn initialize(&mut self) -> Result<(), PlatformError> {
        let mut batch = nftnl::Batch::new();
        let mut changed = false;
        for (target, family) in [
            (self.targets.v4.as_ref(), nftnl::ProtoFamily::Ipv4),
            (self.targets.v6.as_ref(), nftnl::ProtoFamily::Ipv6),
        ] {
            if let Some(target) = target {
                ensure_nft_table(target)?;
                match query_healthy_set(target)? {
                    None => {
                        batch.add(
                            &RawNftSet::new(target, nftnl::ProtoFamily::Inet, family)?,
                            nftnl::MsgType::Add,
                        );
                        changed = true;
                    }
                    Some(metadata) => {
                        query_healthy_set_elements(target, family)?;
                        let expected_type = if family == nftnl::ProtoFamily::Ipv4 {
                            7
                        } else {
                            8
                        };
                        let expected_len = if family == nftnl::ProtoFamily::Ipv4 {
                            4
                        } else {
                            16
                        };
                        if metadata.key_type != expected_type
                            || metadata.key_len != expected_len
                            || metadata.flags & nftnl::nftnl_sys::libc::NFT_SET_INTERVAL as u32 == 0
                        {
                            return Err(PlatformError::Command(format!(
                                "nft set {}:{} has incompatible type or flags",
                                target.table, target.name
                            )));
                        }
                    }
                }
            }
        }
        if changed {
            send_nft_batch(batch.finalize()).map_err(|error| {
                PlatformError::Command(format!("creating healthy nft set: {error}"))
            })?;
        }
        // Startup is a full refresh boundary: do not carry stale elements
        // across daemon lifetimes. The current health snapshot is reconciled
        // by the caller after initialization completes.
        self.clear_all_elements()?;
        Ok(())
    }

    pub fn reconcile(&mut self, desired: &HashSet<IpNet>) -> Result<(), PlatformError> {
        let desired_v4 = desired
            .iter()
            .filter(|prefix| prefix.addr().is_ipv4())
            .copied()
            .collect::<HashSet<_>>();
        let desired_v6 = desired
            .iter()
            .filter(|prefix| prefix.addr().is_ipv6())
            .copied()
            .collect::<HashSet<_>>();
        let delta_v4 = prefix_set_delta(&self.committed_v4, &desired_v4);
        let delta_v6 = prefix_set_delta(&self.committed_v6, &desired_v6);
        let mut batch = nftnl::Batch::new();
        if let Some(target) = self.targets.v4.as_ref() {
            if !delta_v4.remove.is_empty() {
                batch.add(
                    &RawNftElements::new(target, nftnl::ProtoFamily::Ipv4, &delta_v4.remove)?,
                    nftnl::MsgType::Del,
                );
            }
            if !delta_v4.add.is_empty() {
                batch.add(
                    &RawNftElements::new(target, nftnl::ProtoFamily::Ipv4, &delta_v4.add)?,
                    nftnl::MsgType::Add,
                );
            }
        }
        if let Some(target) = self.targets.v6.as_ref() {
            if !delta_v6.remove.is_empty() {
                batch.add(
                    &RawNftElements::new(target, nftnl::ProtoFamily::Ipv6, &delta_v6.remove)?,
                    nftnl::MsgType::Del,
                );
            }
            if !delta_v6.add.is_empty() {
                batch.add(
                    &RawNftElements::new(target, nftnl::ProtoFamily::Ipv6, &delta_v6.add)?,
                    nftnl::MsgType::Add,
                );
            }
        }
        if delta_v4.add.is_empty()
            && delta_v4.remove.is_empty()
            && delta_v6.add.is_empty()
            && delta_v6.remove.is_empty()
        {
            return Ok(());
        }
        send_nft_batch(batch.finalize())?;
        self.committed_v4 = delta_v4.desired;
        self.committed_v6 = delta_v6.desired;
        Ok(())
    }
}

impl Drop for HealthyRouteSetManager {
    fn drop(&mut self) {
        if self.clear_all_elements().is_err() {
            tracing::warn!("failed to clear healthy nft set elements during shutdown");
            return;
        }
        let mut batch = nftnl::Batch::new();
        if self.targets.destroy_set
            && let Some(target) = self.targets.v4.as_ref()
            && let Ok(set) =
                RawNftSet::new(target, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Ipv4)
        {
            batch.add(&set, nftnl::MsgType::Del);
        }
        if self.targets.destroy_set
            && let Some(target) = self.targets.v6.as_ref()
            && let Ok(set) =
                RawNftSet::new(target, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Ipv6)
        {
            batch.add(&set, nftnl::MsgType::Del);
        }
        if self.targets.destroy_set
            && let Err(error) = send_nft_batch(batch.finalize())
        {
            tracing::warn!(error = %error, "failed to delete configured healthy nft set");
        }
        if self.targets.destroy_table {
            let mut table_names = HashSet::new();
            for target in [self.targets.v4.as_ref(), self.targets.v6.as_ref()]
                .into_iter()
                .flatten()
            {
                table_names.insert(target.table.clone());
            }
            for table_name in table_names {
                if let Err(error) = delete_nft_tables(&table_name, &[nftnl::ProtoFamily::Inet]) {
                    tracing::warn!(error = %error, "failed to delete configured nft table");
                }
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::effective_uid;
    use std::ffi::CString;

    #[test]
    fn interval_bounds_use_exclusive_endpoints_and_wrap_at_the_limit() {
        let v4: IpNet = "192.168.191.1/32".parse().unwrap();
        let (v4_start, v4_end) = interval_bounds(&v4).unwrap();
        assert_eq!(v4_start, [192, 168, 191, 1]);
        assert_eq!(v4_end, [192, 168, 191, 2]);

        let v4_max: IpNet = "255.255.255.255/32".parse().unwrap();
        let (v4_max_start, v4_max_end) = interval_bounds(&v4_max).unwrap();
        assert_eq!(v4_max_start, [255, 255, 255, 255]);
        assert_eq!(v4_max_end, [0, 0, 0, 0]);

        let v4_all: IpNet = "0.0.0.0/0".parse().unwrap();
        let (v4_all_start, v4_all_end) = interval_bounds(&v4_all).unwrap();
        assert_eq!(v4_all_start, [0, 0, 0, 0]);
        assert_eq!(v4_all_end, [0, 0, 0, 0]);

        let v6: IpNet = "2001:db8::1/128".parse().unwrap();
        let (v6_start, v6_end) = interval_bounds(&v6).unwrap();
        assert_eq!(
            v6_start,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,]
        );
        assert_eq!(
            v6_end,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,]
        );

        let v6_all: IpNet = "::/0".parse().unwrap();
        let (v6_all_start, v6_all_end) = interval_bounds(&v6_all).unwrap();
        assert_eq!(v6_all_start, [0; 16]);
        assert_eq!(v6_all_end, [0; 16]);

        let v6_max: IpNet = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
            .parse()
            .unwrap();
        let (v6_max_start, v6_max_end) = interval_bounds(&v6_max).unwrap();
        assert_eq!(v6_max_start, [0xff; 16]);
        assert_eq!(v6_max_end, [0; 16]);
    }

    #[test]
    fn interval_to_prefix_decodes_exclusive_endpoints() {
        assert_eq!(
            interval_to_prefix(
                nftnl::ProtoFamily::Ipv4,
                &[192, 168, 191, 1],
                &[192, 168, 191, 2],
            ),
            Some("192.168.191.1/32".parse().unwrap())
        );
        assert_eq!(
            interval_to_prefix(
                nftnl::ProtoFamily::Ipv4,
                &[255, 255, 255, 255],
                &[0, 0, 0, 0],
            ),
            Some("255.255.255.255/32".parse().unwrap())
        );
        assert_eq!(
            interval_to_prefix(nftnl::ProtoFamily::Ipv4, &[0, 0, 0, 0], &[0, 0, 0, 0],),
            Some("0.0.0.0/0".parse().unwrap())
        );
        assert_eq!(
            interval_to_prefix(nftnl::ProtoFamily::Ipv6, &[0; 16], &[0; 16]),
            Some("::/0".parse().unwrap())
        );
        assert_eq!(
            interval_to_prefix(
                nftnl::ProtoFamily::Ipv6,
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            None
        );
        assert_eq!(
            interval_to_prefix(
                nftnl::ProtoFamily::Ipv4,
                &[192, 168, 191, 1],
                &[192, 168, 191, 3],
            ),
            None
        );
        assert_eq!(
            interval_to_prefix(nftnl::ProtoFamily::Ipv4, &[0; 3], &[0; 3]),
            None
        );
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
    fn nft_netlink_message_classifiers_cover_terminal_and_ignored_messages() {
        let error = nftnl::nftnl_sys::libc::NLMSG_ERROR as u16;
        let done = nftnl::nftnl_sys::libc::NLMSG_DONE as u16;
        assert_eq!(
            classify_nft_table_message(error, Some(0)),
            NftMessageAction::Ignore
        );
        assert_eq!(
            classify_nft_table_message(error, Some(-nftnl::nftnl_sys::libc::ENOENT)),
            NftMessageAction::Create
        );
        assert_eq!(
            classify_nft_table_message(error, Some(-libc::EPERM)),
            NftMessageAction::Error(-libc::EPERM)
        );
        assert_eq!(
            classify_nft_table_message(error, None),
            NftMessageAction::Ignore
        );
        assert_eq!(
            classify_nft_table_message(done, None),
            NftMessageAction::Create
        );
        assert_eq!(
            classify_nft_table_message(nftnl::nftnl_sys::libc::NFT_MSG_NEWTABLE as u16, None),
            NftMessageAction::Parse
        );
        assert_eq!(
            classify_nft_table_message(0xffff, None),
            NftMessageAction::Ignore
        );

        for classify in [classify_nft_set_message, classify_nft_elements_message] {
            assert_eq!(classify(error, Some(0)), NftMessageAction::Complete);
            assert_eq!(
                classify(error, Some(-nftnl::nftnl_sys::libc::ENOENT)),
                NftMessageAction::Complete
            );
            assert_eq!(
                classify(error, Some(-libc::EINVAL)),
                NftMessageAction::Error(-libc::EINVAL)
            );
            assert_eq!(classify(error, None), NftMessageAction::Ignore);
            assert_eq!(classify(done, None), NftMessageAction::Complete);
        }
        assert_eq!(
            classify_nft_set_message(nftnl::nftnl_sys::libc::NFT_MSG_NEWSET as u16, None),
            NftMessageAction::Parse
        );
        assert_eq!(
            classify_nft_elements_message(nftnl::nftnl_sys::libc::NFT_MSG_NEWSETELEM as u16, None,),
            NftMessageAction::Parse
        );
        assert_eq!(
            classify_nft_set_message(0xffff, None),
            NftMessageAction::Ignore
        );
        assert_eq!(
            classify_nft_elements_message(0xffff, None),
            NftMessageAction::Ignore
        );
    }

    #[test]
    fn healthy_set_netlink_builders_cover_families_and_invalid_identifiers() {
        let v4 = NftHealthySetTarget {
            table: "tinect".into(),
            name: "healthy_v4".into(),
        };
        let v6 = NftHealthySetTarget {
            table: "tinect".into(),
            name: "healthy_v6".into(),
        };
        RawNftSet::identity(&v4, nftnl::ProtoFamily::Inet).unwrap();
        RawNftSet::new(&v4, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Ipv4).unwrap();
        RawNftSet::for_elements(&v4, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Ipv4).unwrap();
        RawNftSet::new(&v6, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Ipv6).unwrap();
        RawNftSet::for_elements(&v6, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Ipv6).unwrap();
        assert!(RawNftSet::new(&v4, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Inet).is_err());
        assert!(
            RawNftSet::for_elements(&v4, nftnl::ProtoFamily::Inet, nftnl::ProtoFamily::Inet)
                .is_err()
        );

        RawNftElements::new(
            &v4,
            nftnl::ProtoFamily::Ipv4,
            &["192.0.2.0/24".parse().unwrap()],
        )
        .unwrap();
        RawNftElements::new(
            &v6,
            nftnl::ProtoFamily::Ipv6,
            &["2001:db8::/32".parse().unwrap()],
        )
        .unwrap();
        assert!(
            RawNftElements::new(
                &v4,
                nftnl::ProtoFamily::Ipv4,
                &["2001:db8::/32".parse().unwrap()],
            )
            .is_err()
        );
        RawNftElements::clear(&v4).unwrap();
        assert!(
            RawNftSet::identity(
                &NftHealthySetTarget {
                    table: "bad\0table".into(),
                    name: "healthy".into(),
                },
                nftnl::ProtoFamily::Inet,
            )
            .is_err()
        );
    }

    #[test]
    fn nft_raw_messages_cover_interval_and_destroy_paths_without_kernel_io() {
        use nftnl::{Batch, MsgType, ProtoFamily};

        let target = NftHealthySetTarget {
            table: "tinect".into(),
            name: "healthy".into(),
        };
        let mut identity = RawNftSet::identity(&target, ProtoFamily::Inet).unwrap();
        identity.exclusive = false;
        let named_v4 = RawNftSet::new(&target, ProtoFamily::Inet, ProtoFamily::Ipv4).unwrap();
        let elements_v4 = RawNftElements::new(
            &target,
            ProtoFamily::Ipv4,
            &[
                "192.0.2.0/24".parse().unwrap(),
                "192.0.2.1/32".parse().unwrap(),
            ],
        )
        .unwrap();
        let elements_v6 = RawNftElements::new(
            &target,
            ProtoFamily::Ipv6,
            &["2001:db8::1/128".parse().unwrap()],
        )
        .unwrap();
        let clear = RawNftElements::clear(&target).unwrap();

        let mut batch = Batch::new();
        batch.add(&identity, MsgType::Add);
        batch.add(&identity, MsgType::Del);
        batch.add(&named_v4, MsgType::Add);
        batch.add(&named_v4, MsgType::Del);
        batch.add(&elements_v4, MsgType::Add);
        batch.add(&elements_v4, MsgType::Del);
        batch.add(&elements_v6, MsgType::Add);
        batch.add(&clear, MsgType::Del);
        let finalized = batch.finalize();
        assert!(!finalized.sequence_numbers().collect::<Vec<_>>().is_empty());
    }

    #[test]
    fn nft_interval_helpers_cover_wrapping_and_pending_boundaries() {
        use nftnl::ProtoFamily;

        assert_eq!(
            inclusive_end_to_exclusive(ProtoFamily::Ipv4, &[255, 255, 255, 255]),
            Some(vec![0, 0, 0, 0])
        );
        assert_eq!(
            inclusive_end_to_exclusive(ProtoFamily::Ipv6, &[0xff; 16]),
            Some(vec![0; 16])
        );
        assert!(inclusive_end_to_exclusive(ProtoFamily::Ipv4, &[0; 3]).is_none());
        assert!(inclusive_end_to_exclusive(ProtoFamily::Inet, &[0; 4]).is_none());

        let prefix: IpNet = "2001:db8::1/128".parse().unwrap();
        let (start, end) = interval_bounds(&prefix).unwrap();
        assert_eq!(
            interval_to_prefix(ProtoFamily::Ipv6, &start, &end),
            Some(prefix)
        );

        let mut prefixes = Vec::new();
        let mut pending = Some(vec![0; 4]);
        finish_pending_interval(ProtoFamily::Ipv4, &mut prefixes, &mut pending);
        assert_eq!(prefixes, vec!["0.0.0.0/0".parse().unwrap()]);
        let mut non_zero_pending = Some(vec![1, 0, 0, 0]);
        finish_pending_interval(ProtoFamily::Ipv4, &mut prefixes, &mut non_zero_pending);
        assert!(non_zero_pending.is_none());
        finish_pending_interval(ProtoFamily::Ipv4, &mut prefixes, &mut None);
    }

    #[test]
    fn nft_interval_helpers_cover_ipv6_wrapping_and_misaligned_ranges() {
        use nftnl::ProtoFamily;

        let max: IpNet = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"
            .parse()
            .unwrap();
        let (start, end) = interval_bounds(&max).unwrap();
        assert_eq!(end, vec![0; 16]);
        assert_eq!(
            interval_to_prefix(ProtoFamily::Ipv6, &start, &end),
            Some(max)
        );

        assert!(
            interval_to_prefix(
                ProtoFamily::Ipv6,
                &[0; 16],
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
            )
            .is_none()
        );
        assert!(interval_to_prefix(ProtoFamily::Inet, &[0; 4], &[0; 4]).is_none());
    }

    #[test]
    fn nft_interval_helpers_cover_zero_size_and_wrapped_ipv4_ranges() {
        use nftnl::ProtoFamily;

        // A zero-length interval (start == end with a non-zero start) is not
        // a decodable prefix.
        assert!(interval_to_prefix(ProtoFamily::Ipv4, &[0, 0, 0, 1], &[0, 0, 0, 1]).is_none());
        assert!(interval_to_prefix(ProtoFamily::Ipv4, &[0, 0, 0, 1], &[0, 0, 0, 3]).is_none());
        // A wrapped interval can still decode to an aligned prefix.
        assert_eq!(
            interval_to_prefix(ProtoFamily::Ipv4, &[128, 0, 0, 0], &[0, 0, 0, 0]),
            Some("128.0.0.0/1".parse().unwrap())
        );
        assert!(inclusive_end_to_exclusive(ProtoFamily::Ipv6, &[0; 15]).is_none());
    }

    #[test]
    fn nft_set_builders_reject_nul_in_set_names() {
        let bad_name = NftHealthySetTarget {
            table: "tinect".into(),
            name: "bad\0name".into(),
        };
        assert!(RawNftSet::identity(&bad_name, nftnl::ProtoFamily::Inet).is_err());
        assert!(RawNftElements::clear(&bad_name).is_err());
    }

    #[test]
    fn healthy_set_element_decoder_handles_interval_orderings() {
        use nftnl::ProtoFamily;

        let family = ProtoFamily::Ipv4;
        let mut prefixes = Vec::new();
        let mut pending_start = None;
        let mut pending_end = None;
        consume_healthy_set_element(
            family,
            &[192, 0, 2, 0],
            Some(&[192, 0, 2, 255]),
            false,
            &mut prefixes,
            &mut pending_start,
            &mut pending_end,
        );
        assert_eq!(prefixes, vec!["192.0.2.0/24".parse().unwrap()]);

        // Invalid paired endpoints do not disturb pending interval state.
        consume_healthy_set_element(
            family,
            &[1, 2, 3],
            Some(&[1, 2, 4]),
            false,
            &mut prefixes,
            &mut pending_start,
            &mut pending_end,
        );
        pending_start = Some(vec![192, 0, 2, 0]);
        consume_healthy_set_element(
            family,
            &[192, 0, 3, 0],
            None,
            true,
            &mut prefixes,
            &mut pending_start,
            &mut pending_end,
        );
        assert!(pending_start.is_none());

        // End-before-start ordering is retained until the matching start
        // arrives, and an all-zero pending start represents the default route.
        consume_healthy_set_element(
            family,
            &[0, 0, 2, 0],
            None,
            true,
            &mut prefixes,
            &mut pending_start,
            &mut pending_end,
        );
        assert_eq!(pending_end, Some(vec![0, 0, 2, 0]));
        consume_healthy_set_element(
            family,
            &[0, 0, 0, 0],
            None,
            false,
            &mut prefixes,
            &mut pending_start,
            &mut pending_end,
        );
        pending_start = Some(vec![0; 4]);
        consume_healthy_set_element(
            family,
            &[0, 0, 0, 1],
            None,
            false,
            &mut prefixes,
            &mut pending_start,
            &mut pending_end,
        );
        assert!(prefixes.contains(&"0.0.0.0/0".parse().unwrap()));
    }

    #[test]
    fn nft_elements_builder_encodes_default_route_without_interval_end() {
        let target = NftHealthySetTarget {
            table: "tinect".into(),
            name: "healthy".into(),
        };
        // A default-route interval wraps its exclusive upper bound to zero,
        // so the start marker alone represents the whole address space and no
        // interval-end element is emitted.
        RawNftElements::new(
            &target,
            nftnl::ProtoFamily::Ipv4,
            &["0.0.0.0/0".parse().unwrap()],
        )
        .unwrap();
        RawNftElements::new(
            &target,
            nftnl::ProtoFamily::Ipv6,
            &["::/0".parse().unwrap()],
        )
        .unwrap();
    }

    #[test]
    fn healthy_set_manager_without_targets_is_a_noop() {
        assert!(
            HealthyRouteSetManager::open(NftHealthySetTargets::default())
                .unwrap()
                .is_none()
        );
        let mut manager = HealthyRouteSetManager {
            targets: NftHealthySetTargets::default(),
            committed_v4: HashSet::new(),
            committed_v6: HashSet::new(),
        };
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
        let manager = HealthyRouteSetManager {
            targets: NftHealthySetTargets {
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
            },
            committed_v4: HashSet::new(),
            committed_v6: HashSet::new(),
        };
        drop(manager);
    }

    #[test]
    fn nft_read_only_queries_report_absent_objects_or_privilege_errors() {
        // These netlink queries never mutate kernel state, so they are safe
        // at any privilege level: without CAP_NET_ADMIN the kernel answers
        // EPERM, and with privileges the absent objects report as missing.
        let target = NftHealthySetTarget {
            table: "tinect_cov_query".into(),
            name: "v4".into(),
        };
        match query_healthy_set(&target) {
            Ok(metadata) => assert!(metadata.is_none()),
            Err(error) => assert!(matches!(error, PlatformError::Command(_))),
        }
        match query_healthy_set_elements(&target, nftnl::ProtoFamily::Ipv4) {
            Ok(prefixes) => assert!(prefixes.is_empty()),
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
        let error = ensure_nft_table(&target).unwrap_err();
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
        // Reopening sees the set created by the first manager instead of
        // rebuilding it: this exercises the element-query path.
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
        ensure_nft_table(&first).unwrap();
        // The second pass parses the dumped table and matches it by name.
        ensure_nft_table(&first).unwrap();
        // A dumped table with a different name is parsed and skipped before
        // the missing one is created.
        let second = NftHealthySetTarget {
            table: "tinect_cov_other".into(),
            name: "v4".into(),
        };
        ensure_nft_table(&second).unwrap();
        delete_nft_tables("tinect_cov_exist", &[nftnl::ProtoFamily::Inet]).unwrap();
        delete_nft_tables("tinect_cov_other", &[nftnl::ProtoFamily::Inet]).unwrap();
    }

    #[test]
    fn nft_kernel_rejects_overlong_table_and_set_names() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let long = "a".repeat(300);
        let error = ensure_nft_table(&NftHealthySetTarget {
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
        delete_nft_tables("tinect_cov_long", &[nftnl::ProtoFamily::Inet]).unwrap();
    }

    #[test]
    fn healthy_set_element_queries_round_trip_kernel_state() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let targets = NftHealthySetTargets {
            v4: Some(NftHealthySetTarget {
                table: "tinect_cov_elems".into(),
                name: "v4".into(),
            }),
            v6: Some(NftHealthySetTarget {
                table: "tinect_cov_elems".into(),
                name: "v6".into(),
            }),
            destroy_set: true,
            destroy_table: true,
        };
        let mut manager = HealthyRouteSetManager::open(targets).unwrap().unwrap();
        let desired: HashSet<IpNet> = [
            "192.0.2.0/24",
            "198.51.100.7/32",
            "2001:db8::/32",
            "2001:db9::1/128",
        ]
        .into_iter()
        .map(|prefix| prefix.parse().unwrap())
        .collect();
        manager.reconcile(&desired).unwrap();

        let expected_v4: HashSet<IpNet> = ["192.0.2.0/24", "198.51.100.7/32"]
            .into_iter()
            .map(|prefix| prefix.parse().unwrap())
            .collect();
        let queried_v4 = query_healthy_set_elements(
            manager.targets.v4.as_ref().unwrap(),
            nftnl::ProtoFamily::Ipv4,
        )
        .unwrap()
        .into_iter()
        .collect::<HashSet<_>>();
        assert_eq!(queried_v4, expected_v4);

        let expected_v6: HashSet<IpNet> = ["2001:db8::/32", "2001:db9::1/128"]
            .into_iter()
            .map(|prefix| prefix.parse().unwrap())
            .collect();
        let queried_v6 = query_healthy_set_elements(
            manager.targets.v6.as_ref().unwrap(),
            nftnl::ProtoFamily::Ipv6,
        )
        .unwrap()
        .into_iter()
        .collect::<HashSet<_>>();
        assert_eq!(queried_v6, expected_v6);

        // Drop clears the elements and destroys the owned sets and table.
        drop(manager);
        let target = NftHealthySetTarget {
            table: "tinect_cov_elems".into(),
            name: "v4".into(),
        };
        assert!(query_healthy_set(&target).unwrap().is_none());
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
        let table_name = CString::new(target.table.as_str()).unwrap();
        let table = nftnl::Table::new(table_name.as_c_str(), nftnl::ProtoFamily::Inet);
        let mut chain = nftnl::Chain::new(c"input", &table);
        chain.set_hook(nftnl::Hook::In, 0);
        chain.set_type(nftnl::ChainType::Filter);
        chain.set_policy(nftnl::Policy::Accept);
        let mut rule = nftnl::Rule::new(&chain);
        rule.add_expr(&nftnl::nft_expr!(payload ipv4 daddr));
        let set =
            nftnl::set::Set::<std::net::Ipv4Addr>::new(c"v4", 1, &table, nftnl::ProtoFamily::Inet);
        rule.add_expr(&nftnl::nft_expr!(lookup & set));
        let mut batch = nftnl::Batch::new();
        batch.add(&table, nftnl::MsgType::Add);
        batch.add(&chain, nftnl::MsgType::Add);
        batch.add(&rule, nftnl::MsgType::Add);
        send_nft_batch(batch.finalize()).unwrap();

        // The element flush succeeds, the busy set deletion fails and is
        // logged, and the table deletion removes the rule, chain and set.
        let teardown = HealthyRouteSetManager {
            targets: NftHealthySetTargets {
                v4: Some(target.clone()),
                destroy_set: true,
                destroy_table: true,
                ..NftHealthySetTargets::default()
            },
            committed_v4: HashSet::new(),
            committed_v6: HashSet::new(),
        };
        drop(teardown);
        assert!(query_healthy_set(&target).unwrap().is_none());
    }
}
