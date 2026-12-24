//! drop_in_place (core, rustc 1.95) of the consensus message that net_utils::tcp::typed limited_decode (0x27005e0)
//! decodes, #115 0x26b0c40. Layout models: field types and sizes follow the node bytes and the decoder packet
//! RE-012-node115-transport-consensus-decode; names other than Msg are ours. Compiled only, never run.
#![allow(dead_code, unused)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::marker::PhantomPinned;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};

pub type Address = [u8; 20];
pub type Hash = [u8; 32];
/// An 8-byte value distinct from u64, so that its B-tree has its own dying_next (0x2445350) next to the
/// fully inlined tree drop 0x2474d20 of Map<Address, u64>; both trees have 320-byte leaves.
pub struct Amount(pub u64);

pub struct Signature {
    pub limbs: [u64; 8],
    pub recovery: u8,
}

/// Two-form map. Word 0 is the VecDeque capacity or the niche isize::MIN for the tree.
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// 104 bytes. 96-byte rows or the tree walked by dying_next 0x2448aa0 (1,032-byte leaves).
pub struct Qc {
    pub signatures: Map<Address, Signature>,
    pub rest: [u64; 9],
}

/// 144 bytes, destructor 0x26afee0 (272 bytes).
pub struct Tc {
    pub qc: Qc,
    pub timeouts: Map<Address, (u64, Signature)>,
    pub round: u64,
}

/// 248 bytes, destructor 0x26b1510 (443 bytes).
pub enum Justification {
    Timeout(Tc, Option<Qc>),
    Quorum(Qc),
}

/// 304 bytes.
pub struct Block {
    pub parents: Vec<Hash>,
    pub justification: Justification,
    pub rest: [u64; 4],
}

/// Declared in drop order. rustc places first (the larger niche: an explicit Option tag word) at +0.
pub struct StatusHead {
    pub second: Option<(Map<Address, u64>, BTreeSet<Address>)>,
    pub first: Option<BTreeSet<Address>>,
}

pub struct Status {
    pub head: StatusHead,
    pub third: Map<Address, Amount>,
    pub rest: [u64; 15],
}

/// The strong-count release of Arc::drop (rustc 1.95 alloc::sync); drop_slow is reached through the GOT slot
/// 0x64e4cb8 (0x5a8e7c0), so the probe declares it extern.
extern "C-unwind" { fn n115_5a8e7c0(p: *mut Shared); }
pub struct Shared(NonNull<AtomicUsize>);
impl Drop for Shared {
    #[inline]
    fn drop(&mut self) {
        if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) != 1 { return; }
        fence(Ordering::Acquire);
        unsafe { n115_5a8e7c0(self) }
    }
}

pub enum Msg {
    Transactions(Shared),
    Certificate(Tc),
    Proposal(Block, Signature),
    Vote([u64; 12], Signature),
    Timeout((Qc, [u64; 6]), Signature),
    Status(Option<Status>),
    Plain([u64; 37]),
}

/// The decoder reads the 20 bytes first and stores them last, at +0x178.
/// Build device: PhantomPinned makes the type !Unpin, so rustc gives the drop glue parameter no noalias and
/// the glue reloads the Option tag at +8 after the B-tree calls, as #115 does. With noalias the tag stays in a
/// register (891 or 905 bytes, logged). What makes the real type lack noalias is not established.
pub struct Signed {
    pub sender: Address,
    pub msg: Msg,
    #[cfg(not(feature = "unpinned"))]
    pub pin: PhantomPinned,
}

mod heap { #[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc; }

/// Second consumers of three IntoIter types, so their dying_next stays out of line as in #115 (0x2447f90,
/// 0x2448aa0, 0x2445350) and the tree drops inline only the loop.
#[no_mangle] pub fn drain_a(it: &mut std::collections::btree_set::IntoIter<Address>) -> Option<Address> { it.next() }
#[no_mangle] pub fn drain_b(it: &mut std::collections::btree_map::IntoIter<Address, Signature>) -> Option<(Address, Signature)> { it.next() }
#[no_mangle] pub fn drain_c(it: &mut std::collections::btree_map::IntoIter<Address, Amount>) -> Option<(Address, Amount)> { it.next() }

/// The Justification glue has a second use, so it is not inlined into the message glue (0x26b1510 is its own function).
#[no_mangle] pub static K_J: unsafe fn(*mut Justification) = std::ptr::drop_in_place::<Justification>;
#[no_mangle] pub static K_MSG: unsafe fn(*mut Signed) = std::ptr::drop_in_place::<Signed>;
fn main() {
    std::hint::black_box(unsafe { std::ptr::read_volatile(&raw const K_J) });
    std::hint::black_box(unsafe { std::ptr::read_volatile(&raw const K_MSG) });
}
