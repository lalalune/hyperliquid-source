//! Upstream crate: node #115 consensus messages and the users that keep their
//! drop code out of line. Names are descriptive, not recovered.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU32;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::mpsc;

pub type Bytes = Arc<Vec<u8>>;
pub type Address = [u8; 20];
pub type Digest = [u8; 32];
pub struct PeerId(pub [u8; 20]);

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
    Commit(Vec<Committed>, [u64; 5]),
    Tick([u64; 6]),
}
pub enum Stored {
    Block([u8; 39], Box<Header>),
    Bytes([u8; 39], Bytes),
}

/// Peer state handed between tasks.
pub struct PeerView {
    pub rounds: Vec<(u64, BTreeSet<Address>)>,
    pub stakes: Vec<(u64, Stakes)>,
    pub jailed: BTreeSet<Address>,
    pub current: Option<L1Map<Digest, ()>>,
    pub view: View,
}
pub struct View {
    pub known: BTreeSet<PeerId>,
    pub active: BTreeSet<Address>,
    pub fixed: [u64; 2],
    pub flag: bool,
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

/// Senders of a connection: numbered frames and plain frames.
#[repr(C)]
pub struct Links {
    pub numbered: Counted<mpsc::UnboundedSender<Numbered<Frame>>>,
    pub fixed: [u64; 3],
    pub plain: Counted<mpsc::UnboundedSender<Frame>>,
}
/// Senders of a peer: numbered buffers and plain buffers.
#[repr(C)]
pub struct Outputs {
    pub numbered: Counted<mpsc::UnboundedSender<Numbered<Bytes>>>,
    pub fixed: [u64; 3],
    pub plain: Counted<mpsc::UnboundedSender<Bytes>>,
}
#[inline(never)]
pub fn release<T>(
    rx: mpsc::UnboundedReceiver<T>,
    tx: mpsc::UnboundedSender<T>,
    counter: Arc<AtomicU64>,
) {
    drop(Counted {
        end: rx,
        counter: counter.clone(),
    });
    drop(Counted { end: tx, counter });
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
        one::<Frame> as fn(_, _, _),
        one::<Timeout> as fn(_, _, _),
        list::<Split> as fn(_, _, _, _),
        list::<Frame> as fn(_, _, _, _),
        list::<Timeout> as fn(_, _, _, _),
    );
}
#[inline(never)]
pub fn map_users() {
    // These users move functions between units, so only some builds have them.
    #[cfg(more)]
    black_box(one::<Stakes> as fn(_, _, _));
    #[cfg(more)]
    black_box(one::<Counted<mpsc::UnboundedSender<PeerView>>> as fn(_, _, _));
    keep!(
        one::<Outputs> as fn(_, _, _),
        list::<Outputs> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Task>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Task>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Task>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Task>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Stored>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Stored>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Stored>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Stored>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Message>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Message>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Message>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Message>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Frame>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Frame>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Frame>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Frame>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<String>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<String>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<String>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<String>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Bytes>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Bytes>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Bytes>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Bytes>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<u64>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<u64>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<u64>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<u64>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Words>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Words>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Words>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Words>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Numbered<Bytes>>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Numbered<Bytes>>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Numbered<Bytes>>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Numbered<Bytes>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedReceiver<Numbered<Frame>>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedReceiver<Numbered<Frame>>>> as fn(_, _, _, _),
        one::<mpsc::UnboundedReceiver<Numbered<Frame>>> as fn(_, _, _),
        list::<mpsc::UnboundedReceiver<Numbered<Frame>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Task>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Task>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Stored>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Stored>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Message>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Message>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Frame>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Frame>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<String>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<String>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Bytes>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Bytes>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<u64>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<u64>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Words>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Words>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Numbered<Bytes>>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Numbered<Bytes>>>> as fn(_, _, _, _),
        one::<Counted<mpsc::UnboundedSender<Numbered<Frame>>>> as fn(_, _, _),
        list::<Counted<mpsc::UnboundedSender<Numbered<Frame>>>> as fn(_, _, _, _),
        one::<SnapshotInner> as fn(_, _, _),
        list::<SnapshotInner> as fn(_, _, _, _),
        one::<Option<Stakes>> as fn(_, _, _),
        one::<L1Map<Address, Weight>> as fn(_, _, _),
        one::<L1Map<Address, u64>> as fn(_, _, _),
        read::<Address, Signature> as fn(_, _),
        read::<Address, TimeoutSignature> as fn(_, _),
        read::<Address, u64> as fn(_, _),
        read_set::<Address> as fn(_, _),
        list::<Message> as fn(_, _, _, _),
        list::<Task> as fn(_, _, _, _),
        list::<Stored> as fn(_, _, _, _),
        one::<Message> as fn(_, _, _),
        one::<Task> as fn(_, _, _),
        one::<Stored> as fn(_, _, _),
        one::<Box<Outbound>> as fn(_, _, _),
        one::<Status> as fn(_, _, _),
        one::<Qc> as fn(_, _, _),
        one::<Tc> as fn(_, _, _),
        one::<Parent> as fn(_, _, _),
        one::<View> as fn(_, _, _),
        one::<BTreeSet<PeerId>> as fn(_, _, _),
        one::<L1Map<Digest, ()>> as fn(_, _, _),
        one::<Option<L1Map<Digest, ()>>> as fn(_, _, _),
    );
}
#[inline(never)]
pub fn channel_users() {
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
}
