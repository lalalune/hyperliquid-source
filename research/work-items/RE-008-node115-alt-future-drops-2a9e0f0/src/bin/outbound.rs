//! `Outbound`, the message to a peer, as modelled by RE-008-node115-consensus-identity-batch-17, dropped where `Status` is inlined
//! (0x57e22a0). Names are descriptive, not recovered.
//! The program only keeps the functions; it is never run. MIT.
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use up::Bytes;

#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

pub type Address = [u8; 20];
pub type Digest = [u8; 32];
/// Insertion-ordered ring for few entries, tree for many.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
pub struct TimeoutSignature {
    pub round: u64,
    pub signature: Signature,
}

#[repr(C)]
pub struct Qc {
    pub signatures: L1Map<Address, Signature>,
    pub rounds: [u64; 5],
    pub block: Digest,
}
#[repr(C)]
pub struct Tc {
    pub high_qc: Qc,
    pub signatures: L1Map<Address, TimeoutSignature>,
    pub round: u64,
}
pub enum Parent {
    Qc(Qc),
    Tc { tc: Tc, extra: Option<Qc> },
}
#[repr(C)]
pub struct Header {
    pub transactions: Vec<Digest>,
    pub parent: Parent,
    pub fixed: [u64; 13],
}
pub struct Stakes {
    pub weights: L1Map<Address, u64>,
    pub jailed: BTreeSet<Address>,
}
pub struct SnapshotInner {
    pub stakes: Option<Stakes>,
    pub peers: Option<BTreeSet<Address>>,
}
pub struct Snapshot {
    pub inner: SnapshotInner,
    pub rounds: L1Map<Address, u64>,
}
pub struct Status {
    pub snapshot: Option<Snapshot>,
    pub fixed: [u64; 3],
    pub validator: Address,
    pub number: u32,
}

#[repr(C)]
pub struct Row {
    pub key: [u64; 4],
    pub data: Bytes,
}

/// A header with its rows, 432 bytes.
#[repr(C)]
pub struct Committed {
    pub header: Header,
    pub rows: Vec<Row>,
    pub fixed: [u64; 4],
}
/// A header with 24 more bytes that own nothing.
pub struct Sent {
    pub header: Header,
    pub fixed: [u64; 3],
}
/// Messages to peers, 400 bytes. The last variant owns nothing.
pub enum Outbound {
    Bytes(Bytes),
    Tc(Tc),
    Block(Sent),
    Vote([u64; 20]),
    Qc(Qc),
    Status(Status),
    Tick(u64),
}
pub enum Task {
    Send(Box<Outbound>),
    Bytes(Bytes),
    Commit(Vec<Committed>, [u64; 5]),
    Tick([u64; 6]),
}

/// Reading a map by value keeps its step function out of line.
#[inline(never)]
fn read<K, V>(map: L1Map<K, V>, each: fn(K, V)) {
    match map {
        L1Map::Small(ring) => ring.into_iter().for_each(|(k, v)| each(k, v)),
        L1Map::Large(tree) => {
            for (k, v) in tree {
                each(k, v)
            }
        }
    }
}
#[inline(never)]
fn read_set<K>(set: BTreeSet<K>, each: fn(K)) {
    for k in set {
        each(k)
    }
}
#[inline(never)]
fn one<T>(a: T, b: T, c: &mut Option<T>) {
    drop(a);
    *c = None;
    drop(b)
}
#[inline(never)]
fn drop_task(p: *mut Task) {
    unsafe { std::ptr::drop_in_place(p) }
}
#[inline(never)]
fn drop_outbound(p: *mut Outbound) {
    unsafe { std::ptr::drop_in_place(p) }
}

/// Other users of the parts, which keep them out of line in the drop of `Outbound`.
fn main() {
    black_box(read::<Address, Signature> as fn(_, _));
    black_box(read::<Address, TimeoutSignature> as fn(_, _));
    black_box(read::<Address, u64> as fn(_, _));
    black_box(read_set::<Address> as fn(_, _));
    black_box(one::<Stakes> as fn(_, _, _));
    black_box(one::<Tc> as fn(_, _, _));
    black_box(one::<Parent> as fn(_, _, _));
    black_box(drop_task as *const ());
    black_box(drop_outbound as *const ());
}
