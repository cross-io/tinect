//! Request/response exchanges on NETLINK_NETFILTER, shared by the nftables
//! queries and ctnetlink, with a bounds-checked reader for the replies.

use std::io;
use std::ops::ControlFlow;
use std::os::fd::AsRawFd;
use std::time::Duration;

const HEADER_LEN: usize = std::mem::size_of::<libc::nlmsghdr>();
/// `nlmsghdr` followed by the netfilter `nfgenmsg`.
const NETFILTER_HEADER_LEN: usize = HEADER_LEN + 4;

/// One message in a received netlink buffer.
pub(super) struct NetlinkMessage<'a> {
    kind: u16,
    sequence: u32,
    bytes: &'a [u8],
}

impl<'a> NetlinkMessage<'a> {
    pub(super) fn kind(&self) -> u16 {
        self.kind
    }

    /// The message for C parsers. Messages [`NetfilterSocket`] receives are
    /// aligned for them: they start at 4-byte aligned offsets of its `u32`
    /// buffer.
    pub(super) fn header(&self) -> *const libc::nlmsghdr {
        let header = self.bytes.as_ptr().cast::<libc::nlmsghdr>();
        debug_assert!(header.is_aligned());
        header
    }

    /// The attributes after the netfilter header.
    pub(super) fn attributes(&self) -> io::Result<&'a [u8]> {
        self.bytes
            .get(NETFILTER_HEADER_LEN..)
            .ok_or_else(|| invalid("truncated netfilter message header"))
    }

    /// The negated errno carried by an NLMSG_ERROR message; zero is an ACK.
    fn error(&self) -> io::Result<i32> {
        let error = self
            .bytes
            .get(HEADER_LEN..HEADER_LEN + 4)
            .ok_or_else(|| invalid("truncated netlink error message"))?;
        Ok(i32::from_ne_bytes(
            error.try_into().expect("checked length"),
        ))
    }
}

/// The messages of one received netlink buffer, in order.
pub(super) struct NetlinkMessages<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> NetlinkMessages<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn fail(&mut self, message: &str) -> Option<io::Result<NetlinkMessage<'a>>> {
        self.offset = self.bytes.len();
        Some(Err(invalid(message)))
    }
}

impl<'a> Iterator for NetlinkMessages<'a> {
    type Item = io::Result<NetlinkMessage<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset == self.bytes.len() {
            return None;
        }
        let Some(header) = self.bytes.get(self.offset..self.offset + HEADER_LEN) else {
            return self.fail("truncated netlink message header");
        };
        let length = u32::from_ne_bytes(header[0..4].try_into().expect("checked length")) as usize;
        if length < HEADER_LEN || self.offset + length > self.bytes.len() {
            return self.fail("invalid netlink message length");
        }
        let kind = u16::from_ne_bytes(header[4..6].try_into().expect("checked length"));
        let sequence = u32::from_ne_bytes(header[8..12].try_into().expect("checked length"));
        let bytes = &self.bytes[self.offset..self.offset + length];
        self.offset = (self.offset + length)
            .next_multiple_of(4)
            .min(self.bytes.len());
        Some(Ok(NetlinkMessage {
            kind,
            sequence,
            bytes,
        }))
    }
}

/// The payload of the first attribute of type `wanted` in `bytes`.
pub(super) fn find_attribute(bytes: &[u8], wanted: u16) -> io::Result<Option<&[u8]>> {
    let mut offset = 0_usize;
    while offset < bytes.len() {
        let header = bytes
            .get(offset..offset + 4)
            .ok_or_else(|| invalid("truncated netlink attribute"))?;
        let length = u16::from_ne_bytes(header[0..2].try_into().expect("checked length")) as usize;
        if length < 4 || offset + length > bytes.len() {
            return Err(invalid("invalid netlink attribute length"));
        }
        // The top two bits are the NESTED and NET_BYTEORDER flags.
        let kind = u16::from_ne_bytes(header[2..4].try_into().expect("checked length")) & 0x3fff;
        if kind == wanted {
            return Ok(Some(&bytes[offset + 4..offset + length]));
        }
        offset += length.next_multiple_of(4);
    }
    Ok(None)
}

pub(super) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// How a netlink exchange ended.
pub(super) enum Reply<T> {
    /// The message handler stopped the exchange with this value.
    Stopped(T),
    /// The kernel ended it with this errno; zero is an ACK or a dump's end.
    Ended(i32),
}

/// A NETLINK_NETFILTER socket for one request at a time.
pub(super) struct NetfilterSocket {
    socket: mnl::Socket,
    sequence: u32,
    /// `u32` storage keeps every received `nlmsghdr` aligned. 64 KiB holds
    /// the largest single netlink read the kernel produces for a dump.
    buffer: Vec<u32>,
}

impl NetfilterSocket {
    pub(super) fn open() -> io::Result<Self> {
        Ok(Self {
            socket: mnl::Socket::new(mnl::Bus::Netfilter)?,
            sequence: 0,
            buffer: vec![0; 16 * 1024],
        })
    }

    pub(super) fn set_receive_timeout(&self, timeout: Duration) -> io::Result<()> {
        let timeout = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        let rc = unsafe {
            libc::setsockopt(
                self.socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                std::ptr::from_ref(&timeout).cast(),
                std::mem::size_of_val(&timeout) as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// The sequence number for the next request: never zero, which the
    /// kernel uses for unsolicited messages.
    pub(super) fn next_sequence(&mut self) -> u32 {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        self.sequence
    }

    /// Sends `request` and passes each reply that carries its sequence
    /// number to `on_message`, until the handler breaks or the kernel ends
    /// the exchange with NLMSG_ERROR (an ACK or an error) or NLMSG_DONE.
    pub(super) fn exchange<T>(
        &mut self,
        request: &[u8],
        mut on_message: impl FnMut(&NetlinkMessage<'_>) -> io::Result<ControlFlow<T>>,
    ) -> io::Result<Reply<T>> {
        let sequence = request
            .get(8..12)
            .ok_or_else(|| invalid("truncated netlink request"))?;
        let sequence = u32::from_ne_bytes(sequence.try_into().expect("checked length"));
        self.socket.send(request)?;
        loop {
            // SAFETY: every bit pattern is a valid `u8`, and the byte view
            // covers exactly the `u32` storage it borrows.
            let buffer = unsafe {
                std::slice::from_raw_parts_mut(
                    self.buffer.as_mut_ptr().cast::<u8>(),
                    std::mem::size_of_val(self.buffer.as_slice()),
                )
            };
            let length = self.socket.recv_raw(buffer)?;
            for message in NetlinkMessages::new(&buffer[..length]) {
                let message = message?;
                if message.sequence != sequence {
                    continue;
                }
                match i32::from(message.kind) {
                    libc::NLMSG_ERROR => return Ok(Reply::Ended(-message.error()?)),
                    libc::NLMSG_DONE => return Ok(Reply::Ended(0)),
                    _ => {
                        if let ControlFlow::Break(value) = on_message(&message)? {
                            return Ok(Reply::Stopped(value));
                        }
                    }
                }
            }
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0_u8; HEADER_LEN];
        bytes[0..4].copy_from_slice(&((HEADER_LEN + payload.len()) as u32).to_ne_bytes());
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[8..12].copy_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn messages_are_read_with_padding_and_bounds_checks() {
        // An unaligned first message is padded to the next 4-byte boundary.
        let mut bytes = message(1, 1, &[0]);
        bytes.resize(20, 0);
        bytes.extend_from_slice(&message(2, 7, &[0; 8]));
        let mut messages = NetlinkMessages::new(&bytes);
        let first = messages.next().unwrap().unwrap();
        assert_eq!((first.kind(), first.sequence), (1, 1));
        let second = messages.next().unwrap().unwrap();
        assert_eq!((second.kind(), second.sequence), (2, 7));
        assert_eq!(second.error().unwrap(), 0);
        assert_eq!(second.attributes().unwrap(), &[0; 4]);
        assert!(messages.next().is_none());

        let short = message(libc::NLMSG_ERROR as u16, 1, &[]);
        let short = NetlinkMessages::new(&short).next().unwrap().unwrap();
        assert!(short.error().is_err());
        assert!(short.attributes().is_err());

        // A truncated header, a length below the header size, or one past the
        // buffer end stops the iteration with an error.
        assert!(NetlinkMessages::new(&[0; 15]).next().unwrap().is_err());
        for length in [15_u32, 32] {
            let mut bytes = vec![0_u8; 16];
            bytes[0..4].copy_from_slice(&length.to_ne_bytes());
            let mut messages = NetlinkMessages::new(&bytes);
            assert!(messages.next().unwrap().is_err());
            assert!(messages.next().is_none());
        }
    }

    #[test]
    fn attributes_are_found_with_bounds_checks() {
        // Two attributes: kind 9 (padded), then a NESTED-flagged kind 7.
        let bytes = [5, 0, 9, 0, 1, 0, 0, 0, 7, 0, 7, 0x80, 1, 2, 3, 0];
        assert_eq!(find_attribute(&bytes, 9).unwrap(), Some(&[1][..]));
        assert_eq!(find_attribute(&bytes, 7).unwrap(), Some(&[1, 2, 3][..]));
        assert_eq!(find_attribute(&bytes, 8).unwrap(), None);
        assert!(find_attribute(&[3, 0, 1, 0], 1).is_err());
        assert!(find_attribute(&[4, 0, 1], 1).is_err());
        assert!(find_attribute(&[8, 0, 1, 0, 0, 0], 1).is_err());
    }

    #[test]
    fn sequence_numbers_skip_zero_when_wrapping() {
        let Ok(mut socket) = NetfilterSocket::open() else {
            return;
        };
        assert_eq!(socket.next_sequence(), 1);
        socket.sequence = u32::MAX;
        assert_eq!(socket.next_sequence(), 1);
        assert_eq!(socket.next_sequence(), 2);
    }
}
