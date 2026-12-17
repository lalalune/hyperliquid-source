//! Upstream crate: the types and accessors that node #115 `consensus` state methods use.
//! Names are descriptive, not recovered. Accessor bodies are stand-ins.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

pub type Address = [u8; 20];
pub type Digest = [u8; 32];

/// Insertion-ordered ring for few entries, tree for many.
#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(Clone, Copy)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
#[derive(Clone, Copy)]
pub struct TimeoutSignature {
    pub round: u64,
    pub signature: Signature,
}
/// A quorum certificate, 104 bytes. Declaration order is the order in which #115 copies
/// the fields. The compiler moves the map to offset 0. The words are five separate scalars.
#[derive(Clone)]
pub struct Qc {
    pub word20: u64,
    pub word28: u64,
    pub word30: u64,
    pub word38: u64,
    pub word40: u64,
    pub digest: Digest,
    pub signatures: L1Map<Address, Signature>,
}
/// A timeout certificate, 144 bytes.
#[derive(Clone)]
pub struct Tc {
    pub round: u64,
    pub high_qc: Qc,
    pub signatures: L1Map<Address, TimeoutSignature>,
}
pub enum Parent {
    Qc(Qc),
    Tc { tc: Tc, extra: Option<Qc> },
}

/// The 46-variant consensus error, 72 bytes. Only three variants own memory.
pub enum Error {
    HardforkMismatch { observed: Hardfork, current: Hardfork },
    BadSignature,
    Data { hash: [u8; 32], rounds: [u64; 4] }, Byte(u8), V04, V05, V06, V07, V08, V09, V0a, V0b,
    ExtraRound(u64),
    WrongProposer { proposer: Address, expected: Address },
    V0e, V0f,
    BadSigner(String, String),
    V11, V12,
    BadA(String),
    V14, V15, V16, V17, V18, V19, V1a, V1b, V1c, V1d, V1e, V1f,
    BadB { msg: String, n: u32 },
    V21, V22, V23, V24, V25, V26, V27, V28,
    TooManyTransactions(usize),
    DuplicateTransaction(Digest),
    V2b, UnknownSigner(Address),
    OutOfOrder { round: u64, parent: u64, grandparent: u64 },
}

/// Validator histories, 0x358 bytes.
#[repr(C)]
pub struct Validators {
    pub _a: [u64; 4],
    pub word20: u64,
    pub _b: [u64; 5],
    pub hardfork: Hardfork,
    pub word60: u64,
    pub _c: [u64; 94],
}
impl Validators {
    #[inline(never)]
    pub fn proposer(&self, round: u64, seed: u64) -> Result<Address, Error> {
        black_box((self, round, seed));
        Err(Error::V04)
    }
    /// Whether the signers hold enough stake.
    #[inline(never)]
    pub fn quorum(&self, stakes: &L1Map<Address, u64>, signers: &BTreeSet<Address>) -> bool {
        black_box((self, stakes, signers));
        black_box(true)
    }
    #[inline(never)]
    pub fn stakes(&self, round: u64) -> Result<&L1Map<Address, u64>, Error> {
        black_box((self, round));
        Err(Error::V04)
    }
}

/// The signed part of a timeout, 152 bytes.
pub struct TimeoutBody {
    pub address: Address,
    pub context_a: u64,
    pub context_b: u64,
    pub round: u64,
    pub high_qc: Qc,
}
/// The signed part of a vote, 96 bytes.
pub struct Vote {
    pub digest: Digest,
    pub hardfork: Hardfork,
    pub round: u64,
    pub parent: u64,
    pub grandparent: u64,
    pub address: Address,
}
/// The signed part of a block, 304 bytes.
#[repr(C)]
pub struct Block {
    pub transactions: Vec<Digest>,
    pub parent: Parent,
    pub word110: u64,
    pub word118: u32,
    pub proposer: Address,
}
pub struct Status {
    pub certificate: Qc,
    pub words: [u64; 8],
}
/// The signed part of a peer message, 56 bytes.
#[repr(C)]
pub struct Peer {
    pub value: u64,
    pub first: Address,
    pub second: Address,
    pub code: u32,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hardfork {
    pub version: u64,
    pub round: u64,
}
pub struct Signed<T> {
    pub signature: Signature,
    pub body: T,
}
/// What a timeout signs, boxed.
pub struct TimeoutPayload {
    pub context_a: u64,
    pub context_b: u64,
    pub round: u64,
    pub certificate_round: u64,
    pub address: Address,
}
pub enum Payload<'a> {
    Block(&'a Block),
    Vote(&'a Vote),
    Timeout(Box<TimeoutPayload>),
    Status(&'a Status),
    Peer(&'a Peer),
}
#[inline(never)]
pub fn verify(payload: &Payload, address: &Address, signature: &Signature, stakes: &L1Map<Address, u64>) -> bool {
    black_box((payload, address, signature, stakes));
    black_box(true)
}
/// The sponge of the hash crate. Absorbing and squeezing are stand-ins.
pub struct Keccak {
    pub state: [u64; 25],
    pub offset: usize,
    pub rate: usize,
    pub delim: u8,
    pub squeezing: bool,
}
impl Keccak {
    #[inline]
    pub fn v256() -> Keccak {
        Keccak { state: [0; 25], offset: 0, rate: 136, delim: 1, squeezing: false }
    }
    #[inline(never)]
    pub fn update(&mut self, input: &[u8]) {
        black_box((self, input));
        assert!(black_box(true));
    }
    #[inline(never)]
    pub fn finalize(self, output: &mut [u8]) {
        black_box((self, output));
        assert!(black_box(true));
    }
}

/// Sorts entries by key. The library's merge sort is instantiated here and shared.
pub fn order<K: Ord, V>(entries: &mut [(K, V)]) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
}
/// Instantiates the sort.
#[inline(never)]
pub fn order_timeouts(entries: &mut [(Address, TimeoutSignature)]) {
    order(entries)
}
/// A one-word error whose table starts with its release function.
#[repr(transparent)]
pub struct Report(std::ptr::NonNull<unsafe fn(*mut u8)>);
impl Drop for Report {
    #[inline]
    fn drop(&mut self) {
        unsafe { (**(self.0.as_ptr() as *mut *mut unsafe fn(*mut u8)))(self.0.as_ptr() as *mut u8) }
    }
}
#[inline(never)]
pub fn recover(signature: &Signature, digest: Digest) -> Result<Address, Report> {
    black_box((signature, digest));
    assert!(black_box(true));
    Ok([0; 20])
}
/// The checks that follow a block's signature. A stand-in for its callers.
#[inline(never)]
pub fn block_rules(block: &Block, validators: &Validators) -> Result<(), Error> {
    black_box((block, validators));
    Err(Error::V04)
}

/// Options of one log call.
#[repr(C)]
#[derive(Default)]
pub struct Level(Option<&'static str>, pub bool, bool, bool, bool, bool, bool);
/// Stand-in for the log sink.
#[inline(never)]
pub fn log(level: Level, message: std::fmt::Arguments, source: &std::panic::Location) {
    black_box((level, message, source));
}
