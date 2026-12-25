#![allow(dead_code, unused_imports)]
use std::collections::BTreeSet;
use base_stub::L1Map;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Validator(pub [u8; 32]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
#[derive(Clone, Copy)]
pub struct Signature { pub r: [u64; 4], pub s: [u64; 4], pub v: u8 }
pub enum Status<V> { Q(V), N }
pub struct Votes<A, B, S> { pub hvs: L1Map<B, S>, pub vks: L1Map<A, S> }
pub struct Round<V, A, B, S> { pub vts: L1Map<V, Votes<A, B, S>>, pub qst: Status<V> }
#[repr(C)]
pub struct Hard { pub q: f64, pub i: f64 }
#[repr(C)]
pub struct Tracker<P, K, V, A, B, S> { pub name: String, pub i: L1Map<K, Round<V, A, B, S>>, pub hsc: P }
impl<V: Ord, A: Ord + Copy, B, S> Round<V, A, B, S> {
    #[inline(always)]
    fn signers(&self) -> Option<BTreeSet<A>> {
        let Status::Q(value) = &self.qst else { return None };
        let state = self.vts.get(value)?;
        Some(state.vks.keys().copied().collect())
    }
}
impl Hard {
    #[inline(always)]
    fn absent<A: Ord + Copy>(&self, eligible: &BTreeSet<A>, signed: &BTreeSet<A>) -> Option<Vec<A>> {
        if self.i == 0.0 || eligible.is_empty() { return None; }
        let missing: Vec<A> = eligible.iter().copied().filter(|a| !signed.contains(a)).collect();
        if self.i >= 1.0 - missing.len() as f64 / eligible.len() as f64 { Some(missing) } else { None }
    }
}
impl Hard {
    #[inline(always)]
    fn review<V: Ord, A: Ord + Copy, B, S>(&self, state: Round<V, A, B, S>, eligible: &BTreeSet<A>) {
        let Some(signed) = state.signers() else { return };
        self.absent(eligible, &signed);
    }
}
impl<V: Ord, A: Ord + Copy, B, S> Tracker<Hard, u64, V, A, B, S> {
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
