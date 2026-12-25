//! One block, its child and its batches, as received from another node.
use crate::types::*;
use parking_lot::Mutex;
use std::{hint::black_box, sync::Arc};
use tiny_keccak::{Hasher, Keccak};

pub enum Signable<'a> { Block(&'a Block), Other(&'a u64) }
#[inline(never)]
fn digest_of(what: &Signable) -> Hash { check(what); black_box(Hash([0; 32])) }
#[inline(never)]
fn check_signed(block: &SignedBlock, validators: &Validators) -> Result<(), Error> { check(block); check(validators); black_box(Ok(())) }
#[inline(never)]
fn check_child(child: &SignedBlock, parent: &Hash, round: u64, validators: &Validators) -> Result<(), Error> {
    check(child); check(parent); check(&round); check(validators); black_box(Ok(()))
}
fn keccak(data: &[u8]) -> Hash {
    let mut out = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut out);
    Hash(out)
}

fn same<T: PartialEq + Copy>(got: &T, expected: &T, error: impl FnOnce(T, T) -> Error) -> Result<(), Error> { if got != expected { return Err(error(*got, *expected)); } Ok(()) }
/// Weight for a type's module, so that rustc keeps that module in a unit of its own. Never called by the compared code.
pub trait Weight { fn weight<const N: u64>(x: u64) -> u64; }
macro_rules! weigh { ($($n:literal)*) => { $(black_box(N ^ $n);)* } }
macro_rules! weights { ($($t:ty),*) => { $(impl Weight for $t { #[inline(never)] fn weight<const N: u64>(x: u64) -> u64 {
    weigh!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63);
    black_box(x)
} })* } }
weights!(std::collections::BTreeMap<u64, u64>, L1Map<u64, u64>, Bundle);
#[inline(never)]
pub fn weigh_all() { black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<0>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<1>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<2>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<3>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<4>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<5>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<6>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<7>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<8>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<9>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<10>(1)); black_box(<std::collections::BTreeMap<u64, u64> as Weight>::weight::<11>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<0>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<1>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<2>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<3>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<4>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<5>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<6>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<7>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<8>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<9>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<10>(1)); black_box(<L1Map<u64, u64> as Weight>::weight::<11>(1)); black_box(<Bundle as Weight>::weight::<0>(1)); black_box(<Bundle as Weight>::weight::<1>(1)); black_box(<Bundle as Weight>::weight::<2>(1)); black_box(<Bundle as Weight>::weight::<3>(1)); black_box(<Bundle as Weight>::weight::<4>(1)); black_box(<Bundle as Weight>::weight::<5>(1)); black_box(<Bundle as Weight>::weight::<6>(1)); black_box(<Bundle as Weight>::weight::<7>(1)); black_box(<Bundle as Weight>::weight::<8>(1)); black_box(<Bundle as Weight>::weight::<9>(1)); black_box(<Bundle as Weight>::weight::<10>(1)); black_box(<Bundle as Weight>::weight::<11>(1)); }
#[derive(Clone)]
pub struct Bundle { pub block: Arc<Certified>, pub batches: Arc<Batches> }
impl Bundle {
    #[inline(never)]
    pub fn verify(&self, expected: &Expected) -> Result<(), Error> {
        let Expected { round, validators, parent, child: with_child } = *expected;
        let Certified { block: signed, child } = &*self.block;
        if !(child.is_none() || with_child) { return Err(Error::UnexpectedChild); }
        let qc = signed.block.parent.qc();
        if qc.round != round { return Err(Error::Round { got: qc.round, expected: round }); }
        if let Some(parent) = parent { same(&qc.hash, &parent, |got, expected| Error::Parent { got, expected })?; }
        check_signed(signed, validators)?;
        if let Some((hash, _)) = self.batches.rows.iter().find(|(hash, data)| { let hash = *hash; keccak(data) != hash }) { return Err(Error::Batch(*hash)); }
        if !self.batches.rows.iter().map(|(hash, _)| hash).eq(&signed.block.batches) { return Err(Error::Batches); }
        if !with_child { return Ok(()); }
        let Some(child) = child else { return Err(Error::MissingChild) };
        check_child(child, &digest_of(&Signable::Block(&signed.block)), signed.block.round(), validators)
    }
}
/// The bundles kept for other nodes, by round.
#[repr(C)]
pub struct Kept { _before: [u64; 6], bundles: L1Map<u64, Bundle> }
#[repr(C)]
pub struct Served { _before: [u64; 6], kept: Arc<Mutex<Kept>> }
impl Served {
    /// The last kept block that is committed by a child.
    #[inline(never)]
    pub fn last_committed(&self) -> Option<Bundle> {
        self.kept.lock().bundles.iter().map(|(_, bundle)| bundle).rev().find(|bundle| bundle.block.child.is_some()).cloned()
    }
}
/// Other callers, so that the callees stay calls.
#[inline(never)]
pub fn others(block: &SignedBlock, validators: &Validators, word: &u64) {
    check(&digest_of(&Signable::Other(word)));
    check(&digest_of(&Signable::Block(&block.block)));
    check(&check_signed(block, validators).is_ok());
    check(&check_child(block, &Hash([1; 32]), *word, validators).is_ok());
}
#[inline(never)]
pub fn keep() { black_box([Bundle::verify as *const (), Served::last_committed as *const (), others as *const (), weigh_all as *const ()]); }
