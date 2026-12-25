#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Vote rows kept per key (`l1/src/raw_signature_tracker.rs`). Names of generic parameters are ours.
use base_stub::L1Map;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
#[derive(Clone, Copy)]
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }

pub enum QuorumStatus<V> { Q(V), N }
pub struct ValueState<A, B, S> { pub hvs: L1Map<B, S>, pub vks: L1Map<A, S> }
pub struct UniqueKeyState<V, A, B, S> { pub vts: L1Map<V, ValueState<A, B, S>>, pub qst: QuorumStatus<V> }
#[repr(C)]
pub struct HardQuorum { pub q: f64, pub i: f64 }
#[repr(C)]
pub struct RawSignatureTracker<P, K, V, A, B, S> { pub name: String, pub i: L1Map<K, UniqueKeyState<V, A, B, S>>, pub hsc: P }

impl<V: Ord, A: Ord + Copy, B, S> UniqueKeyState<V, A, B, S> {
    #[inline]
    fn signers(&self) -> Option<BTreeSet<A>> {
        let QuorumStatus::Q(value) = &self.qst else { return None };
        let state = self.vts.get(value)?;
        Some(state.vks.keys().copied().collect())
    }
}
impl HardQuorum {
    #[inline]
    fn review<V: Ord, A: Ord + Copy, B, S>(&self, state: UniqueKeyState<V, A, B, S>, eligible: &BTreeSet<A>) {
        let Some(signed) = state.signers() else { return };
        self.absent(eligible, &signed);
    }
    #[inline]
    fn absent<A: Ord + Copy>(&self, eligible: &BTreeSet<A>, signed: &BTreeSet<A>) -> Option<Vec<A>> {
        if self.i == 0.0 || eligible.is_empty() { return None; }
        let missing: Vec<A> = eligible.iter().copied().filter(|a| !signed.contains(a)).collect();
        if 1.0 - missing.len() as f64 / eligible.len() as f64 <= self.i { Some(missing) } else { None }
    }
}
impl<V: Ord, A: Ord + Copy, B, S> RawSignatureTracker<HardQuorum, u64, V, A, B, S> {
    #[inline(never)]
    pub fn prune(&mut self, cutoff: u64, eligible: &&BTreeSet<A>) -> Vec<u64> {
        let kept = self.i.split_off(&cutoff);
        let removed = std::mem::replace(&mut self.i, kept);
        let mut keys = Vec::with_capacity(removed.len());
        for (key, state) in removed {
            self.hsc.review(state, eligible);
            keys.push(key);
        }
        keys
    }
}
/// The same collector in the library crate.
#[inline(never)]
pub fn keys_of_rows(m: &L1Map<Address, [u64; 11]>) -> Vec<Address> { m.keys().copied().collect() }
