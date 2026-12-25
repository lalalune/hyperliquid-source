//! Stand-ins for the consensus types: sizes, offsets, niches and ownership only. Names are descriptive.
pub use crate::l1_map::L1Map;
use std::{hint::black_box, sync::Arc};
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
#[inline(never)]
pub fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }

/// The consensus error: 72 bytes, 46 variants. Only the ones made here have their real fields.
#[repr(u8)]
pub enum Error {
    V00, V01, V02 { hash: Hash, rounds: [u64; 4] }, V03, V04, V05, V06, V07, V08, V09, V0a, V0b, V0c, V0d, V0e, V0f, V10(String, String), V11, V12, V13(String), V14, V15,
    Round { got: u64, expected: u64 }, Parent { got: Hash, expected: Hash }, Batch(Hash), Batches, UnexpectedChild, MissingChild,
    V1c, V1d, V1e, V1f, V20 { msg: String, n: u32 }, V21, V22, V23, V24, V25, V26, V27 { batch: Hash, by: Hash }, V28, V29, V2a, V2b, V2c, V2d,
}
pub struct Time { pub date: i32, pub second: u32, pub nanos: u32 }
#[derive(Clone, Copy)]
pub struct Signature(pub [u32; 18]);
#[derive(Clone, Copy)]
pub struct TimeoutSignature(pub [u32; 20]);
pub struct Qc { pub word20: u64, pub word28: u64, pub round: u64, pub word38: u64, pub epoch: u64, pub hash: Hash, pub signers: L1Map<Address, Signature> }
pub struct Tc { pub round: u64, pub high_qc: Qc, pub signers: L1Map<Address, TimeoutSignature> }
pub enum Parent { Qc(Qc), Tc { tc: Tc, extra: Option<Qc> } }
impl Parent {
    pub fn round(&self) -> u64 { match self { Parent::Qc(qc) => qc.round, Parent::Tc { tc, .. } => tc.round } }
    pub fn qc(&self) -> &Qc { self.pick(|x| x) }
 fn pick<'a, R>(&'a self, f: impl Fn(&'a Qc) -> R) -> R { f(match self { Parent::Qc(qc) => qc, Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc) }) }
}
pub struct Block { pub batches: Vec<Hash>, pub parent: Parent, pub time: Time, pub proposer: Address }
impl Block {
    pub fn round(&self) -> u64 { self.with_round(|round| round.saturating_add(1)) }
    fn with_round(&self, next: impl Fn(u64) -> u64) -> u64 { next(self.parent.round()) }
}
pub struct SignedBlock { pub block: Block, pub signature: Signature }
/// A block and, for a committed one, the block whose certificate commits it.
pub struct Certified { pub block: SignedBlock, pub child: Option<SignedBlock> }
/// The batches that a block names.
pub struct Batches { pub time: u64, pub rows: Vec<(Hash, Arc<Vec<u8>>)> }
pub struct Validators(pub [u64; 4]);
#[repr(C)]
pub struct Expected<'a> { pub round: u64, pub validators: &'a Validators, pub parent: Option<Hash>, pub child: bool }
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Error>() == 72 && size_of::<Result<(), Error>>() == 72 && size_of::<SignedBlock>() == 0x178);
    assert!(offset_of!(Certified, block) == 0 && offset_of!(Certified, child) == 0x178 && size_of::<Certified>() == 0x2f0);
    assert!(offset_of!(Expected, parent) == 0x10 && offset_of!(Expected, child) == 0x31);
};
