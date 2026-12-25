//! Stand-ins for the consensus types. Unknown fields are words; functions that are only called here have opaque bodies.
use crate::{Address, l1_map::L1Map};
use std::hint::black_box;
use std::sync::Arc;
pub type Hash = [u8; 32];
#[inline(never)]
pub fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }

#[repr(u8)]
pub enum Error { V00, V01, V02 { hash: Hash, rounds: [u64; 4] }, V03, V04, V05, V06, V07, V08, V09, V0a, V0b, V0c, V0d, V0e, V0f, V10(String, String), V11, V12, V13(String), V14, V15, V16, V17, V18, V19, V1a, V1b, V1c, V1d, V1e, V1f, V20 { msg: String, n: u32 }, V21, V22, V23, V24, V25, V26, NonceTaken { batch: Hash, by: Hash }, V28, V29, V2a, V2b, V2c, V2d }

/// Date, seconds and nanoseconds of a naive UTC time.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { pub date: i32, pub second: u32, pub nanos: u32 }
impl Time {
    pub const EPOCH: Time = Time { date: 0xf6401a, second: 0, nanos: 0 };
    #[inline(never)]
    pub fn seconds_since(&self, other: Time) -> f64 { check(self); check(&other); black_box(0.0) }
    #[inline(never)]
    pub fn after(self, seconds: f64) -> Time { check(&seconds); black_box(self) }
}

#[derive(Clone, Copy)]
pub struct Signature(pub [u32; 18]);
#[derive(Clone, Copy)]
pub struct TimeoutSignature(pub [u32; 20]);
#[derive(Clone)]
pub struct Qc { pub word20: u64, pub word28: u64, pub round: u64, pub word38: u64, pub epoch: u64, pub hash: Hash, pub signers: L1Map<Address, Signature> }
#[derive(Clone)]
pub struct Tc { pub round: u64, pub high_qc: Qc, pub signers: L1Map<Address, TimeoutSignature> }
#[derive(Clone)]
pub enum Parent { Qc(Qc), Tc { tc: Tc, extra: Option<Qc> } }
impl Parent {
    pub fn round(&self) -> u64 {
        match self { Parent::Qc(qc) => qc.round, Parent::Tc { tc, .. } => tc.round }
    }
    pub fn qc(&self) -> &Qc {
        match self { Parent::Qc(qc) => qc, Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc) }
    }
}
#[derive(Clone)]
pub struct Block { pub batches: Vec<Hash>, pub parent: Parent, pub time: Time, pub proposer: Address }
impl Block {
    pub fn round(&self) -> u64 { self.with_round(|round| round.saturating_add(1)) }
    fn with_round(&self, next: impl Fn(u64) -> u64) -> u64 { next(self.parent.round()) }
}
pub struct SignedBlock { pub block: Block, pub signature: Signature }

/// One signed batch of transactions.
#[repr(C)]
pub struct Batch { pub words: [u64; 3], pub nonce: u64, pub signer: Address, pub body: Arc<Vec<u8>> }

#[repr(C)]
pub struct Vote { pub words: [u64; 4], pub word20: u64, pub word28: u64, pub round: u64, pub parent: u64, pub epoch: u64, pub signer: Address }
impl Vote {
    #[inline(never)]
    pub fn new(signer: Address, block: &Block) -> Vote {
        check(&signer); check(block);
        Vote { words: black_box([0; 4]), word20: 0, word28: 0, round: block.round(), parent: 0, epoch: black_box(1), signer }
    }
}
#[repr(C)]
pub struct Stakes(L1Map<Address, u64>);
impl Stakes {
    #[inline(never)]
    pub fn contains_key(&self, key: &Address) -> bool { check(self); check(key); black_box(true) }
}
pub struct Selector(pub [u64; 41]);
impl Selector {
    #[inline(never)]
    pub fn stakes(&self, epoch: u64) -> Result<&Stakes, Error> { check(self); check(&epoch); black_box(Err(Error::V04)) }
    #[inline(never)]
    pub fn leader(&self, round: u64, epoch: u64) -> Result<Address, Error> { check(self); check(&(round, epoch)); black_box(Err(Error::V04)) }
}
pub struct Policy(pub [u64; 1]);
impl Policy {
    #[inline(never)]
    pub fn check(&self, hash: &Hash, batch: &Batch) -> Result<(), Error> { check(self); check(hash); check(batch); black_box(Ok(())) }
}
static ARGUMENTS: std::sync::LazyLock<String> = std::sync::LazyLock::new(String::new);
#[inline(never)]
pub fn cached_arguments() -> &'static String { &ARGUMENTS }
