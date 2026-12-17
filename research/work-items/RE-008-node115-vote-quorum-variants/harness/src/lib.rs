#![allow(dead_code)]
use base::{Address, Digest, L1Map, Voter};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;

struct J;
#[inline(always)]
fn fl(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}
unsafe impl GlobalAlloc for J {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = fl(l);
        if f == 0 { base::je_malloc(l.size()) } else { base::je_mallocx(l.size(), f) }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        base::je_sdallocx(p, l.size(), fl(l))
    }
}
#[global_allocator]
static G: J = J;

pub struct Votes<A, B, V> {
    pub first: L1Map<A, V>,
    pub second: L1Map<B, V>,
}
impl<A: Clone, B: Clone, V: Clone> Clone for Votes<A, B, V> {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            first: { let m = self.first.clone(); m },
            second: self.second.clone(),
        }
    }
}

pub trait Quorum<S, R> {
    fn reached(&self, rule: &R, set: &BTreeSet<S>) -> bool;
}

impl<A: Ord + Copy, B: Ord + Copy, V> Votes<A, B, V> {
    #[inline(never)]
    pub fn quorum<R, QA: Quorum<A, R>, QB: Quorum<B, R>>(&self, a: &QA, r: &R, b: &QB) -> bool {
        a.reached(r, &key_set(&self.first))
            && b.reached(r, &key_set(&self.second))
    }
}

#[repr(C)]
pub struct Sets {
    pub head: [u64; 11],
    pub epoch: u64,
}
pub struct Share(pub f64);
#[repr(C)]
pub struct Weights(pub [u64; 5]);

#[inline(never)]
pub fn sets_has_quorum(sets: &Sets, epoch: u64, voters: &BTreeSet<Digest>) -> bool {
    let (h, e, c) = black_box((sets.head[0], epoch, voters.len()));
    assert_ne!(h, e);
    c > 3
}
#[inline(never)]
pub fn share_has_quorum(rule: &Share, all: &&BTreeSet<Address>, voters: &BTreeSet<Address>) -> bool {
    let (r, a, c) = black_box((rule.0.to_bits(), all.len(), voters.len()));
    assert_ne!(r, a as u64);
    c > 3
}

impl Quorum<Digest, Share> for Sets {
    #[inline]
    fn reached(&self, _: &Share, set: &BTreeSet<Digest>) -> bool {
        sets_has_quorum(self, self.epoch, set)
    }
}
impl Quorum<Address, Share> for Weights {
    #[inline]
    fn reached(&self, _: &Share, set: &BTreeSet<Address>) -> bool {
        base::ext_weigh(&self.0, set)
    }
}
impl Quorum<Address, Share> for &BTreeSet<Address> {
    #[inline]
    fn reached(&self, r: &Share, set: &BTreeSet<Address>) -> bool {
        share_has_quorum(r, self, set)
    }
}

#[derive(Clone, Copy)]
pub struct Sig { pub r: [u64; 4], pub s: [u64; 4], pub v: u64 }

pub enum Status<D> { Done(D), Open }
pub struct Record<D, A, B, V> { pub status: Status<D>, pub votes: L1Map<D, Votes<A, B, V>> }
impl<D, A, B, V> Record<D, A, B, V> {
    fn done(&self) -> Option<&D> { match &self.status { Status::Done(d) => Some(d), Status::Open => None } }
}
#[repr(C)]
pub struct Tracker<K, D, A, B, V, R> {
    pub head: [u64; 3],
    pub map: L1Map<K, Record<D, A, B, V>>,
    pub rule: R,
}

#[inline(never)]
pub fn get_quorum_537(t: &Tracker<u64, Digest, Digest, Address, Sig, Share>, key: u64) -> Option<(Votes<Digest, Address, Sig>, Digest)> {
    let record = t.map.get(&key)?;
    let d = record.done()?;
    let votes = record.votes.get(d)?;
    Some((votes.clone(), d.clone()))
}

#[inline(never)]
pub fn quorum_5373810(v: &Votes<Digest, Address, Sig>, a: &Sets, r: &Share, b: &&BTreeSet<Address>) -> bool {
    v.quorum(a, r, b)
}
#[inline(never)]
pub fn quorum_3687710(v: &Votes<Digest, Address, ()>, a: &Sets, r: &Share, b: &&BTreeSet<Address>) -> bool {
    v.quorum(a, r, b)
}
#[inline(never)]
pub fn quorum_3686fc0(v: &Votes<Address, Address, ()>, a: &Weights, r: &Share, b: &&BTreeSet<Address>) -> bool {
    v.quorum(a, r, b)
}


#[no_mangle]
pub static S_SETS: fn(&Sets, u64, &BTreeSet<Digest>) -> bool = sets_has_quorum;
#[no_mangle]
pub static S_SHARE: fn(&Share, &&BTreeSet<Address>, &BTreeSet<Address>) -> bool = share_has_quorum;
#[no_mangle]
pub static S_GET_QUORUM: fn(&Tracker<u64, Digest, Digest, Address, Sig, Share>, u64) -> Option<(Votes<Digest, Address, Sig>, Digest)> = get_quorum_537;
#[no_mangle]
pub static S_Q5373810: fn(&Votes<Digest, Address, Sig>, &Sets, &Share, &&BTreeSet<Address>) -> bool = quorum_5373810;
#[no_mangle]
pub static S_Q3687710: fn(&Votes<Digest, Address, ()>, &Sets, &Share, &&BTreeSet<Address>) -> bool = quorum_3687710;
#[no_mangle]
pub static S_Q3686FC0: fn(&Votes<Address, Address, ()>, &Weights, &Share, &&BTreeSet<Address>) -> bool = quorum_3686fc0;

#[inline(never)]
pub fn use_addr_into_iter(s: BTreeSet<Address>) -> usize {
    let mut c = 0;
    for a in s {
        if black_box(a.0[0]) > 0 { c += 1; }
    }
    c
}
#[inline(never)]
pub fn use_addr_into_iter2(s: BTreeSet<Address>) -> usize {
    let mut it = s.into_iter();
    let mut c = 0;
    while let Some(a) = it.next() {
        if black_box(a.0[1]) > 0 { c += 1; }
    }
    c
}
#[no_mangle]
pub static S_U1: fn(BTreeSet<Address>) -> usize = use_addr_into_iter;
#[no_mangle]
pub static S_U2: fn(BTreeSet<Address>) -> usize = use_addr_into_iter2;

#[inline(never)]
pub fn keep_fi1(m: &L1Map<Digest, Sig>) -> BTreeSet<Digest> { m.iter().map(|(k, _)| *k).collect() }
#[inline(never)]
pub fn keep_fi2(m: &L1Map<Digest, ()>) -> BTreeSet<Digest> { m.iter().map(|(k, _)| *k).collect() }
#[inline(never)]
pub fn keep_fi3(m: &L1Map<Address, Sig>) -> BTreeSet<Address> { m.iter().map(|(k, _)| *k).collect() }
#[inline(never)]
pub fn keep_fi4(m: &L1Map<Address, ()>) -> BTreeSet<Address> { m.iter().map(|(k, _)| *k).collect() }
#[no_mangle] pub static S_FI1: fn(&L1Map<Digest, Sig>) -> BTreeSet<Digest> = keep_fi1;
#[no_mangle] pub static S_FI2: fn(&L1Map<Digest, ()>) -> BTreeSet<Digest> = keep_fi2;
#[no_mangle] pub static S_FI3: fn(&L1Map<Address, Sig>) -> BTreeSet<Address> = keep_fi3;
#[no_mangle] pub static S_FI4: fn(&L1Map<Address, ()>) -> BTreeSet<Address> = keep_fi4;

#[inline]
fn key_set<K: Ord + Copy, V>(m: &L1Map<K, V>) -> BTreeSet<K> { m.iter().map(|(k, _)| *k).collect() }

pub struct ExtRule(pub [u64; 4]);
impl Quorum<Voter, Share> for ExtRule {
    #[inline]
    fn reached(&self, r: &Share, set: &BTreeSet<Voter>) -> bool { base::ext_share(&r.0, &self.0, set) }
}
#[inline(never)]
pub fn quorum_28aa050(v: &Votes<Address, Address, Sig>, a: &Weights, r: &Share, b: &&BTreeSet<Address>) -> bool { v.quorum(a, r, b) }
#[inline(never)]
pub fn quorum_28a9b70(v: &Votes<Digest, Voter, ()>, a: &Sets, r: &Share, b: &ExtRule) -> bool { v.quorum(a, r, b) }
#[no_mangle] pub static S_Q28AA050: fn(&Votes<Address, Address, Sig>, &Weights, &Share, &&BTreeSet<Address>) -> bool = quorum_28aa050;
#[no_mangle] pub static S_Q28A9B70: fn(&Votes<Digest, Voter, ()>, &Sets, &Share, &ExtRule) -> bool = quorum_28a9b70;
