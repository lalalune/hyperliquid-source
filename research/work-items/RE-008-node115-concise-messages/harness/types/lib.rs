//! Clean-room model of the consensus types of node #115 and of their short form for the message log. MIT.
//! Sizes, offsets, niches and ownership only. Names are descriptive.
#![allow(dead_code)]
pub mod l1_map;
pub use l1_map::L1Map;
use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
#[derive(Clone, Copy)]
pub struct Time { pub date: std::num::NonZeroI32, pub second: u32, pub nanos: u32 }
#[derive(Clone, Copy)]
pub struct Hardfork { pub version: u64, pub round: u64 }
#[derive(Clone, Copy)]
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
#[derive(Clone, Copy)]
pub struct TimeoutSignature { pub round: u64, pub signature: Signature }
pub struct Qc { pub hardfork: Hardfork, pub round: u64, pub parent_round: u64, pub committed_round: u64, pub hash: Hash, pub signers: L1Map<Address, Signature> }
pub struct Tc { pub round: u64, pub high_qc: Qc, pub signers: L1Map<Address, TimeoutSignature> }
pub enum Parent { Qc(Qc), Tc { tc: Tc, extra: Option<Qc> } }
impl Parent {
    pub fn round(&self) -> u64 { match self { Parent::Qc(qc) => qc.round, Parent::Tc { tc, .. } => tc.round } }
    pub fn qc(&self) -> &Qc { match self { Parent::Qc(qc) => qc, Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc) } }
    pub fn tc(&self) -> Option<&Tc> { match self { Parent::Qc(_) => None, Parent::Tc { tc, .. } => Some(tc) } }
}
pub struct Block { pub batches: Vec<Hash>, pub parent: Parent, pub time: Time, pub proposer: Address }
impl Block { 
    pub fn round(&self) -> u64 { self.with_round(|round| round.saturating_add(1)) }
    fn with_round(&self, next: impl Fn(u64) -> u64) -> u64 { next(self.parent.round()) }
 }
pub enum Signable<'a> { Block(&'a Block), Other(&'a u64) }
#[inline(never)]
pub fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }
#[inline(never)]
fn digest_of(what: &Signable) -> Hash { check(what); black_box(Hash([0; 32])) }
pub struct QcConcise { pub hardfork: Hardfork, pub round: u64, pub parent_round: u64, pub committed_round: u64, pub hash: Hash, pub signers: Vec<Address> }
pub struct TcConcise { pub round: u64, pub high_qc_round: u64, pub hardfork: Hardfork, pub signers: L1Map<Address, u64> }
pub struct BlockConcise<'a> { pub proposer: Address, pub round: u64, pub batches: &'a [Hash], pub time: Time, pub qc: QcConcise, pub tc: Option<TcConcise>, pub hash: Hash }
impl Qc {
    fn concise(&self) -> QcConcise {
        QcConcise { hardfork: self.hardfork, round: self.round, parent_round: self.parent_round, committed_round: self.committed_round, hash: self.hash, signers: self.signers.keys().copied().collect() }
    }
}
impl Tc {
    #[inline(never)]
    pub fn concise(&self) -> TcConcise { self.short() }
    fn short(&self) -> TcConcise {
        TcConcise { round: self.round, high_qc_round: self.high_qc.round, hardfork: self.high_qc.hardfork, signers: self.signers.iter().map(|(who, signed)| (*who, signed.round)).collect() }
    }
}
impl Block {
    #[inline(never)]
    pub fn concise(&self) -> BlockConcise<'_> {
        let hash = digest_of(&Signable::Block(self));
        BlockConcise { proposer: self.proposer, round: self.round(), batches: &self.batches, time: self.time, qc: self.parent.qc().concise(), tc: match &self.parent { Parent::Qc(_) => None, Parent::Tc { tc, .. } => Some(tc.short()) }, hash }
    }
}
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Block>() == 0x130 && offset_of!(Block, parent) == 0x18 && offset_of!(Block, time) == 0x110 && size_of::<BlockConcise>() == 0xf8);
    assert!(offset_of!(BlockConcise, tc) == 0x60 && offset_of!(BlockConcise, batches) == 0xa0 && offset_of!(BlockConcise, round) == 0xb0 && offset_of!(BlockConcise, hash) == 0xb8 && offset_of!(BlockConcise, time) == 0xd8);
    assert!(offset_of!(QcConcise, hardfork) == 0x18 && offset_of!(QcConcise, hash) == 0x40 && offset_of!(TcConcise, round) == 0x20);
};
#[inline(never)]
pub fn others(word: &u64) { check(&digest_of(&Signable::Other(word))); }
pub fn keep() { black_box([Block::concise as *const (), Tc::concise as *const (), others as *const ()]); }
