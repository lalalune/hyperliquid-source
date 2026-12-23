#![allow(dead_code)]
use base::{Address, Digest, L1Map};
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
pub fn share_has_quorum(rule: &Share, all: &&BTreeSet<Address>, voters: &BTreeSet<Address>) -> bool {
    let (r, a, c) = black_box((rule.0.to_bits(), all.len(), voters.len()));
    assert_ne!(r, a as u64);
    c > 3
}

impl Quorum<Digest, Share> for Sets {
    #[inline]
    fn reached(&self, _: &Share, set: &BTreeSet<Digest>) -> bool {
        ua::sets_has_quorum(self, self.epoch, set)
    }
}

impl Quorum<Address, Share> for BTreeSet<Address> {
    #[inline]
    fn reached(&self, r: &Share, set: &BTreeSet<Address>) -> bool {
        base::ext_share(&r.0, self, set)
    }
}
pub type V5373ab0 = Votes<Digest, Address, ()>;
#[no_mangle]
pub static S_Q5373AB0: fn(&V5373ab0, &Sets, &Share, &BTreeSet<Address>) -> bool = V5373ab0::quorum::<Share, Sets, BTreeSet<Address>>;
pub mod ua {
    use super::*;
#[inline(never)]
pub fn sets_has_quorum(sets: &Sets, epoch: u64, voters: &BTreeSet<Digest>) -> bool {
    let (h, e, c) = black_box((sets.head[0], epoch, voters.len()));
    assert_ne!(h, e);
    c > 3
}
    macro_rules! r1 { ($a:ident) => { $a = std::hint::black_box($a.wrapping_mul(3).rotate_left(1)); } }
    macro_rules! r10 { ($a:ident) => { r1!($a); r1!($a); r1!($a); r1!($a); r1!($a); r1!($a); r1!($a); r1!($a); r1!($a); r1!($a); } }
    macro_rules! r100 { ($a:ident) => { r10!($a); r10!($a); r10!($a); r10!($a); r10!($a); r10!($a); r10!($a); r10!($a); r10!($a); r10!($a); } }
    macro_rules! r1000 { ($a:ident) => { r100!($a); r100!($a); r100!($a); r100!($a); r100!($a); r100!($a); r100!($a); r100!($a); r100!($a); r100!($a); } }
    /// Size padding only: keeps this module the largest codegen unit so that rustc merges the std
    /// btree units into the unit of Votes::quorum (see README).
    #[inline(never)]
    pub fn pad(x: u64) -> u64 { let mut a = x; r1000!(a); r1000!(a); r1000!(a); r1000!(a); a }
    #[no_mangle] pub static S_PAD: fn(u64) -> u64 = pad;
    #[inline(never)]
    pub fn u1(m: &L1Map<Address, ()>, n: &L1Map<Address, ()>) -> bool { let a = key_set(m); let b = key_set(n); a.len() > b.len() }
    #[no_mangle] pub static S_U1A: fn(&L1Map<Address, ()>, &L1Map<Address, ()>) -> bool = u1;
    #[inline(never)]
    pub fn u2(m: &L1Map<Digest, ()>) -> Vec<Digest> { keys(m).collect() }
    #[no_mangle] pub static S_U2A: fn(&L1Map<Digest, ()>) -> Vec<Digest> = u2;
}
#[inline]
fn keys<K: Copy, V>(m: &L1Map<K, V>) -> impl Iterator<Item = K> + '_ { m.iter().map(|(k, _)| *k) }
#[inline]
fn key_set<K: Ord + Copy, V>(m: &L1Map<K, V>) -> BTreeSet<K> { keys(m).collect() }
