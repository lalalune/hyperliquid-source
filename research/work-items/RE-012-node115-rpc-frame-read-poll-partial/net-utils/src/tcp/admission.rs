//! Accept-side admission of the node #115 `consensus network` listener:
//! select arm 1 of the server poll 0x2afa140 and the count wrapper
//! 0x29f7280 that builds the connection future.
//!
//! For one accepted connection the native order is:
//!
//! 1. An IPv6 peer is closed before any lookup (`test r13b, 1` at 0x2afa64d,
//!    then the stream destructor 0x2ab9750 at 0x2afa65f). Only the tag is
//!    tested, so an IPv4-mapped IPv6 address is closed too.
//! 2. An IPv4 peer other than exactly 127.0.0.1 (`cmp r15d, 0x100007f` at
//!    0x2afa760) must make 0x4f0e050, called with the label
//!    `server_is_node_ip` (17 bytes at 0x93b5c1), return a nonzero AL.
//!    Otherwise it is closed (`je 0x2afa657` at 0x2afa7d8). The call
//!    computes [`server_is_node_ip`] over the node-IP table.
//! 3. The builder locks the shared registry and takes the count for
//!    (peer address, listener port) through the entry helpers 0x2db50f0 and
//!    0x2423f70. A vacant entry is inserted with 0 (`mov qword ptr
//!    [rsp + 0x18], 0` at 0x242400e for the small form, `xor edx, edx` at
//!    0x2423fda for the large one). A count of at least 2 (`cmp rcx, 2` at
//!    0x29f7444) drops the stream unless the peer is IPv4 127.0.0.1
//!    (`cmp r13d, 0x100007f` at 0x29f7434). Otherwise the count is
//!    incremented, saturating at `u64::MAX` (`inc rcx` and `cmovne` at
//!    0x29f74f3..0x29f74fd), before the unlock.
//!
//! The server allocates the registry once (0x2afa1c0) and hands the same
//! pointer to the external tx builder 0x29f7780. The listener port in the
//! key keeps the listeners apart: 4003 for `consensus network` and 3998 for
//! `consensus external tx`
//! (research/work-items/RE-012-consensus-listener-port-115).
//!
//! Select arm 0 (`consensus external tx`) runs no family test and no
//! `server_is_node_ip` gate: the only transfers between its dispatch target
//! 0x2afa3ca and `call 0x29f7780` at 0x2afa5b2 are memcpy calls, a callsite
//! registration detour that jumps back, and refcount-overflow traps. The
//! builder 0x29f7780 runs the same count step as 0x29f7280 at other input
//! offsets (`cmp r13d, 0x100007f` at 0x29f7924, `cmp rcx, 2` at 0x29f7934,
//! saturating store at 0x29f79a9..0x29f79b7), keyed on the stream's
//! listener port (`movzx r12d, word ptr [rsp + 0x168]` at 0x29f78c0). Its
//! connection poll 0x2af9c10 releases the count with the same saturating
//! decrement (`cmp rcx, 1; adc rcx, -1` at 0x2af9f2d), and its drop glue
//! 0x2aac510 does not. Both count steps and both teardowns were emulated
//! over exact vectors in research/work-items/RE-012-node115-external-tx-admission.
//!
//! Both builders key an IPv6 peer with variant 1 and its 16 address bytes,
//! and the `or dl, bpl` at 0x29f792e/0x29f743e keeps any IPv6 key from the
//! 127.0.0.1 exemption. On #115 no IPv6 peer reaches either arm: the shared
//! acceptor 0x2cc02d0 tags every result IPv4 (`mov word ptr [rbx + 0xc8], 0`
//! at 0x2cc0bff, its only store there) and turns an IPv6 peer into the
//! `ip not v4` error (see [`super::incoming`]).
//!
//! The poll-driven teardown 0x2af96d5 applies a saturating decrement when the
//! key exists (`cmp rcx, 1; adc rcx, -1` at 0x2af97bb) and never removes it.
//! Dropping a suspended connection future skips the decrement, so release is
//! explicit and there is no drop guard.
//!
//! On #115 only `run-validator` reaches the constructor arm that binds these
//! listeners and spawns this server: the runtime builder kind is the
//! immediate 1 (`mov esi, 1` at 0x2ae16cc), so `block_on` always takes the
//! arm with shaper 0x2ae41e0, and its `run-validator` entry (mode byte 1)
//! takes the non-2 arm of constructor 0x2af0660, while `run-non-validator`
//! (mode byte 2) takes the 80-instruction arm that only awaits 0x2af45f0.
//! Constructor 0x2cbbbe0 sits on the unreachable current-thread arm
//! (research/work-items/RE-012-node115-server-is-node-ip).
//!
//! The registry map is an `l1_map` (0x2423f70 panics with "Out of bounds
//! access" at 0x5ee15f). Its key order is not compared; only the counts are
//! observable. The native lock is a byte at registry+0x10 taken with
//! `lock cmpxchg`; `parking_lot::Mutex` stands in for it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use node115_base::l1_map::L1Map;
use parking_lot::Mutex;

#[cfg(feature = "tokio-permits")]
mod rpc;
#[cfg(feature = "tokio-permits")]
pub use rpc::ConsensusRpcAdmission;

/// Cap per (peer address, listener port): `cmp rcx, 2; setae` at 0x29f7444.
pub const MAX_CONNECTIONS_PER_PEER: u64 = 2;

/// The only peer exempt from the cap and from `server_is_node_ip`
/// (`0x100007f` compared at 0x29f7434 and 0x2afa760).
pub const EXEMPT_PEER: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The count key, the builder's descriptor at rsp+0x4c: variant byte,
/// address from +1 and the listener port at +0x12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerKey {
    pub ip: IpAddr,
    pub listener_port: u16,
}

/// The shared per-peer connection counts.
#[derive(Debug, Clone, Default)]
pub struct PeerCounts(Arc<Mutex<L1Map<PeerKey, u64>>>);

impl PeerCounts {
    pub fn new() -> Self {
        Self::default()
    }

    /// The count step of 0x29f7280. Returns `false` when the stream must be
    /// dropped. IPv4 127.0.0.1 is exempt from the cap but is still counted.
    pub fn try_acquire(&self, key: PeerKey) -> bool {
        let mut map = self.0.lock();
        let count = map.entry(key).or_insert(0);
        if *count >= MAX_CONNECTIONS_PER_PEER && key.ip != IpAddr::V4(EXEMPT_PEER) {
            return false;
        }
        *count = count.saturating_add(1);
        true
    }

    /// The teardown step of 0x2af96d5: a saturating decrement when the key
    /// exists. A missing key stays missing.
    pub fn release(&self, key: PeerKey) {
        if let Some(count) = self.0.lock().get_mut(&key) {
            *count = count.saturating_sub(1);
        }
    }

    /// The current count, or `None` when the key was never inserted.
    pub fn count(&self, key: PeerKey) -> Option<u64> {
        self.0.lock().get(&key).copied()
    }
}

/// What arm 1 does with one accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The count was incremented; the connection future is built.
    Admitted,
    /// IPv6 peer, closed at 0x2afa657 before any lookup.
    ClosedIpv6,
    /// `server_is_node_ip` returned false, closed at 0x2afa657.
    ClosedNotNode,
    /// The count was already at the cap, dropped on 0x29f7459..0x29f74ee
    /// (network) or 0x29f7945..0x29f79a4 (external tx).
    ClosedOverLimit,
}

/// Admit one connection accepted on the `consensus network` listener that
/// requested `listener_port`. `server_is_node_ip` is consulted only for IPv4
/// peers other than 127.0.0.1, before the registry is locked.
pub fn admit_network_peer(
    counts: &PeerCounts,
    peer: SocketAddr,
    listener_port: u16,
    server_is_node_ip: impl FnOnce(Ipv4Addr) -> bool,
) -> Admission {
    let SocketAddr::V4(peer) = peer else {
        return Admission::ClosedIpv6;
    };
    let ip = *peer.ip();
    if ip != EXEMPT_PEER && !server_is_node_ip(ip) {
        return Admission::ClosedNotNode;
    }
    if counts.try_acquire(PeerKey {
        ip: IpAddr::V4(ip),
        listener_port,
    }) {
        Admission::Admitted
    } else {
        Admission::ClosedOverLimit
    }
}

/// One node-IP table entry as #115 stores it: a 20-byte key followed by the
/// IPv4 value, 24 bytes per entry.
pub type NodeIpEntry = ([u8; 20], Ipv4Addr);

/// The predicate behind the `server_is_node_ip` call. The closure 0x4fc4e60,
/// reached through the lock-tracking wrapper 0x4f0e050, read-locks the table
/// at object+0x6a8 and answers whether any entry's IPv4 value equals `peer`
/// (`cmp dword ptr [rcx + 0x14], ebp` at 0x4fc5200 for the flat form,
/// `cmp dword ptr [rdx], ebp` at 0x4fc51f1 on the tree iterator's value).
/// The key is never compared, the four octets are compared as stored, and an
/// empty table answers false. The closure's lock timing and statistics do not
/// feed the answer.
pub fn server_is_node_ip<'a>(
    table: impl IntoIterator<Item = &'a NodeIpEntry>,
    peer: Ipv4Addr,
) -> bool {
    table.into_iter().any(|(_, ip)| *ip == peer)
}

/// Admit one connection accepted on the `consensus external tx` listener
/// that requested `listener_port` (arm 0 of 0x2afa140, builder 0x29f7780).
/// There is no family test and no `server_is_node_ip` gate: only the count
/// step of [`PeerCounts::try_acquire`] decides, keyed on the peer address and
/// the listener port. The peer's own port is not part of the key.
pub fn admit_external_tx_peer(
    counts: &PeerCounts,
    peer: SocketAddr,
    listener_port: u16,
) -> Admission {
    if counts.try_acquire(PeerKey {
        ip: peer.ip(),
        listener_port,
    }) {
        Admission::Admitted
    } else {
        Admission::ClosedOverLimit
    }
}

#[cfg(test)]
mod node_ip_vectors;

#[cfg(test)]
mod target_vectors;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn increments_saturate_and_decrements_stop_at_zero() {
        let counts = PeerCounts::new();
        let exempt = PeerKey {
            ip: IpAddr::V4(EXEMPT_PEER),
            listener_port: 4003,
        };
        counts.0.lock().insert(exempt, u64::MAX);
        assert!(counts.try_acquire(exempt));
        assert_eq!(counts.count(exempt), Some(u64::MAX));
        let other = PeerKey {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            listener_port: 4003,
        };
        counts.0.lock().insert(other, u64::MAX);
        assert!(!counts.try_acquire(other));
        assert_eq!(counts.count(other), Some(u64::MAX));
        counts.0.lock().insert(other, 0);
        counts.release(other);
        assert_eq!(counts.count(other), Some(0));
    }
}
