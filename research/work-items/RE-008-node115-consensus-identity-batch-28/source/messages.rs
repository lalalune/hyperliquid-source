//! Message types of node #115 consensus, as batches 15 to 18 recovered their layouts. MIT.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

pub type Bytes = Arc<Vec<u8>>;
pub type Address = [u8; 20];
pub type Digest = [u8; 32];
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
#[repr(C)]
pub struct Committed {
    pub header: Header,
    pub rows: Vec<Row>,
    pub fixed: [u64; 4],
}
pub struct Weight(pub u64);
pub struct Stakes {
    pub weights: L1Map<Address, Weight>,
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

/// A message to peers, 376 bytes. #115 prints these kinds by name.
pub enum Message {
    Tx(Bytes),
    Tc(Tc),
    Block(Header),
    Vote([u64; 20]),
    Timeout(Qc),
    Heartbeat(Status),
    HeartbeatAck(u64),
}
/// A message with its sender's address, 400 bytes.
pub struct Addressed {
    pub message: Message,
    pub from: Address,
}
pub enum Task {
    Send(Box<Addressed>),
    Bytes(Bytes),
    Commit(Vec<Committed>, [u64; 5]),
    Tick([u64; 6]),
}
#[derive(Clone, Copy)]
pub enum Kind { ExternalTx, Tx, Block, Vote, Timeout, Tc, Heartbeat, HeartbeatAck }
impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Kind::ExternalTx => "ExternalTx",
            Kind::Tx => "Tx",
            Kind::Block => "Block",
            Kind::Vote => "Vote",
            Kind::Timeout => "Timeout",
            Kind::Tc => "Tc",
            Kind::Heartbeat => "Heartbeat",
            Kind::HeartbeatAck => "HeartbeatAck",
        })
    }
}
impl Message {
    #[inline]
    pub fn kind(&self) -> Kind {
        match self {
            Message::Tx(_) => Kind::Tx,
            Message::Tc(_) => Kind::Tc,
            Message::Block(_) => Kind::Block,
            Message::Vote(_) => Kind::Vote,
            Message::Timeout(_) => Kind::Timeout,
            Message::Heartbeat(_) => Kind::Heartbeat,
            Message::HeartbeatAck(_) => Kind::HeartbeatAck,
        }
    }
}

/// The heap block of an `Arc`, as std lays it out.
#[repr(C)]
pub struct Shared<T> {
    pub strong: AtomicUsize,
    pub weak: AtomicUsize,
    pub data: T,
}
