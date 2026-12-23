//! Upstream crate: node #115 consensus messages, the values queued between its
//! tasks, and their first users. Field names are descriptive, not recovered.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::mpsc;

pub type Bytes = Arc<Vec<u8>>;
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
#[repr(C)]
pub struct Body {
    pub header: Header,
    pub certified: Option<Certified>,
}
#[repr(C)]
pub struct Certified {
    pub header: Header,
    pub qc: Qc,
}
#[repr(C)]
pub struct Row {
    pub key: [u64; 4],
    pub data: Bytes,
}
pub enum Frame2 {
    Plain(Bytes),
    Split(Arc<Body>, Option<Arc<Vec<Row>>>),
}
pub enum Frame {
    Plain(Bytes),
    Split(Arc<Body>, Arc<Vec<Row>>),
}

#[repr(C)]
pub struct Snapshot {
    pub peers: Option<BTreeSet<Address>>,
    pub stakes: Option<(L1Map<Address, u64>, BTreeSet<Address>)>,
}
#[repr(C)]
pub struct Status {
    pub snapshot: Option<Snapshot>,
    pub rounds: L1Map<Address, u64>,
    pub fixed: [u64; 3],
    pub validator: Address,
    pub number: u32,
}

/// Messages carried with a full header inline.
pub enum Message {
    Block(Header),
    Split(Arc<Body>, Arc<Vec<Row>>),
    Vote([u64; 20]),
    Qc(Qc),
    Tc(Tc),
    Status(Status),
    Peer([u64; 12]),
    Bytes(Bytes),
}
pub enum Outbound {
    Bytes(Bytes),
    Tc(Tc),
    Block(Header),
    Vote([u64; 49]),
    Qc(Qc),
    Status(Status),
}
#[repr(C)]
pub struct Committed {
    pub header: Header,
    pub signatures: L1Map<Address, Signature>,
    pub fixed: [u64; 3],
}
pub enum Task {
    Bytes(Bytes),
    Send(Box<Outbound>),
    Commit(Vec<Committed>),
    Tick([u64; 7]),
}
pub enum Stored {
    Block([u8; 39], Box<Header>),
    Bytes([u8; 39], Bytes),
}

/// Peer state handed between tasks.
#[repr(C)]
pub struct PeerView {
    pub rounds: Vec<(u64, BTreeSet<Address>)>,
    pub stakes: Vec<(u64, L1Map<Address, u64>, BTreeSet<Address>)>,
    pub current: Option<L1Map<Address, u64>>,
    pub heights: BTreeMap<Address, u64>,
    pub active: BTreeSet<Address>,
    pub fixed: [u64; 3],
    pub jailed: BTreeSet<Address>,
}
pub struct Words(pub [u64; 5]);
/// A value behind a number that is never zero.
#[repr(C)]
pub struct Numbered<T>(pub NonZeroU32, pub u64, pub T);

/// One end of a channel together with a shared counter.
pub struct Counted<S> {
    pub end: S,
    pub counter: Arc<AtomicU64>,
}

#[inline(never)]
pub fn release<T>(rx: mpsc::UnboundedReceiver<T>, tx: mpsc::UnboundedSender<T>, counter: Arc<AtomicU64>) {
    drop(Counted {
        end: rx,
        counter: counter.clone(),
    });
    drop(Counted { end: tx, counter });
}
#[inline(never)]
pub fn release_buffers(a: Bytes, b: Arc<Body>, c: Arc<Vec<Row>>) {
    drop(a);
    drop(b);
    drop(c);
}
#[inline(never)]
pub fn users() {
    black_box(release::<Bytes> as fn(_, _, _));
    black_box(release::<String> as fn(_, _, _));
    black_box(release::<Frame> as fn(_, _, _));
    black_box(release::<Words> as fn(_, _, _));
    black_box(release::<u64> as fn(_, _, _));
    black_box(release::<Numbered<Bytes>> as fn(_, _, _));
    black_box(release::<Numbered<Frame>> as fn(_, _, _));
    black_box(release::<Message> as fn(_, _, _));
    black_box(release::<Task> as fn(_, _, _));
    black_box(release::<Stored> as fn(_, _, _));
    black_box(release::<PeerView> as fn(_, _, _));
}
