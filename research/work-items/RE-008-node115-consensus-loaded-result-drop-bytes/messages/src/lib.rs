//! Upstream crate: node #115 consensus messages and the users that keep their
//! drop code out of line. Names are descriptive, not recovered.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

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
pub struct Certified {
    pub header: Header,
    pub qc: Qc,
}
#[repr(C)]
pub struct Body {
    pub header: Header,
    pub certified: Option<Certified>,
}
#[repr(C)]
pub struct Row {
    pub key: [u64; 4],
    pub data: Bytes,
}

/// A header with its transaction buffers, 400 bytes.
#[repr(C)]
pub struct Loaded {
    pub header: Header,
    pub buffers: Vec<Bytes>,
}
/// A header with its rows, 432 bytes.
#[repr(C)]
pub struct Committed {
    pub header: Header,
    pub rows: Vec<Row>,
    pub fixed: [u64; 4],
}
/// A timeout vote that owns its high QC, 224 bytes.
#[repr(C)]
pub struct Timeout {
    pub high_qc: Qc,
    pub fixed: [u64; 15],
}

#[repr(C)]
pub struct Split(pub Arc<Body>, pub Arc<Vec<Row>>);
pub enum Frame {
    Plain(Bytes),
    Split(Arc<Body>, Arc<Vec<Row>>),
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

/// Messages between tasks, 376 bytes. The last variant owns nothing.
pub enum Message {
    Block(Header),
    Split(Arc<Body>, Arc<Vec<Row>>),
    Vote([u64; 20]),
    Qc(Qc),
    Tc(Tc),
    Status(Status),
    Peer([u64; 12]),
    Bytes(Bytes),
    Tick(u64),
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
    Commit(Vec<Committed>),
    Tick([u64; 7]),
}
pub enum Stored {
    Block([u8; 39], Box<Header>),
    Bytes([u8; 39], Bytes),
}

#[inline(never)]
fn one<T>(a: T, b: T, c: &mut Option<T>) {
    drop(a);
    *c = None;
    drop(b)
}
#[inline(never)]
fn list<T>(a: Vec<T>, b: Vec<T>, c: &mut Vec<T>, d: &mut Option<Vec<T>>) {
    *d = None;
    c.clear();
    drop(a);
    drop(b)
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
pub fn release_buffers(a: Bytes, b: Arc<Body>, c: Arc<Vec<Row>>) {
    drop(a);
    drop(b);
    drop(c);
}

macro_rules! keep { ($($f:expr),* $(,)?) => { $(black_box($f);)* } }

#[inline(never)]
pub fn users() {
    keep!(
        one::<Split> as fn(_, _, _),
        one::<Result<Option<Vec<Loaded>>, anyhow::Error>> as fn(_, _, _),
        one::<Result<Option<Vec<Loaded>>, Ee>> as fn(_, _, _),
        one::<std::io::Error> as fn(_, _, _),
        one::<Result<Vec<Committed>, Eg>> as fn(_, _, _),
        one::<Eg> as fn(_, _, _),
        one::<Frame> as fn(_, _, _),
        one::<Timeout> as fn(_, _, _),
        list::<Split> as fn(_, _, _, _),
        list::<Frame> as fn(_, _, _, _),
        list::<Timeout> as fn(_, _, _, _),
    );
}
#[inline(never)]
pub fn map_users() {
    keep!(
        read::<Address, Signature> as fn(_, _),
        read::<Address, TimeoutSignature> as fn(_, _),
        read::<Address, u64> as fn(_, _),
        read_set::<Address> as fn(_, _),
        one::<Message> as fn(_, _, _),
        one::<Outbound> as fn(_, _, _),
        one::<Task> as fn(_, _, _),
        one::<Stored> as fn(_, _, _),
        one::<Result<Vec<Split>, error::NodeError>> as fn(_, _, _),
        one::<error::NodeError> as fn(_, _, _),
        one::<Status> as fn(_, _, _),
        one::<Stakes> as fn(_, _, _),
        one::<Qc> as fn(_, _, _),
        one::<Tc> as fn(_, _, _),
        one::<Parent> as fn(_, _, _),
        one::<Option<Qc>> as fn(_, _, _),
        one::<Body> as fn(_, _, _),
        list::<Committed> as fn(_, _, _, _),
        list::<Message> as fn(_, _, _, _),
        list::<Outbound> as fn(_, _, _, _),
        list::<Status> as fn(_, _, _, _),
        list::<(u64, Stakes)> as fn(_, _, _, _),
    );
}

/// Stand-in error enum: u8 tag, variant 15 owns an io::Error at +0x10, 17 a String; the rest own nothing.
pub enum Ee { V0(u8), V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15(u64, std::io::Error), V16([u64; 3]), V17(String) }
/// Stand-in error enum: u8 tag, 46 variants; 16 owns two Strings, 19 and 32 one String; the rest own nothing.
pub enum Eg { V0(u8), V1([u64; 6]), V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16(String, String), V17, V18, V19(String), V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V32(String), V33, V34, V35, V36, V37, V38, V39, V40, V41, V42, V43, V44, V45 }

/// Glue pointers as in RE-012-node115-node-error-release probe.rs; they keep drop_in_place::<NodeError> out of line.
#[no_mangle]
pub static NODE_ERROR_GLUE: unsafe fn(*mut error::NodeError) = std::ptr::drop_in_place::<error::NodeError>;
#[no_mangle]
pub static CONSENSUS_ERROR_GLUE: unsafe fn(*mut error::ConsensusError) = std::ptr::drop_in_place::<error::ConsensusError>;
#[no_mangle]
pub static STRING_GLUE: unsafe fn(*mut String) = std::ptr::drop_in_place::<String>;
