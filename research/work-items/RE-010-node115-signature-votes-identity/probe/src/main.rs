//! Independent reconstruction of the vote sets used by the raw signature tracker (raw_signature_tracker.rs).
//! `Tracker::add` follows the control flow of #115 0x368fa30 but is not byte-identical; it is the caller that
//! gives the matched helpers their types. Names are ours.
use base::{SatSum, Address, Digest, L1Map, Time};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::num::NonZeroI32;
struct J;
#[inline(always)] fn fl(l: Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
    #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(l); if f == 0 { base::je_malloc(l.size()) } else { base::je_mallocx(l.size(), f) } }
    #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { base::je_sdallocx(p, l.size(), fl(l)) }
}
#[global_allocator] static G: J = J;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Never {}

#[derive(Clone)]
pub enum Signer<A, B> { First(A), Second(B) }
pub struct Signers<A, B> { first: Option<A>, second: Option<B> }
pub struct Votes<A, B, V> { first: L1Map<A, V>, second: L1Map<B, V> }
impl<A, B, V> Default for Votes<A, B, V> { fn default() -> Self { Self { first: L1Map::default(), second: L1Map::default() } } }
impl<A: Clone, B: Clone, V: Clone> Clone for Votes<A, B, V> { fn clone(&self) -> Self { Self { first: self.first.clone(), second: self.second.clone() } } }

pub trait Quorum<S> { fn has(&self, s: &S) -> bool; fn reached(&self, set: &BTreeSet<S>) -> bool; }
impl Quorum<Address> for L1Map<Address, u64> {
    fn has(&self, s: &Address) -> bool { self.contains_key(s) }
    #[inline(never)]
    fn reached(&self, set: &BTreeSet<Address>) -> bool {
        let (mut yes, mut all) = (0u64, 0u64);
        for (k, w) in self.iter() { all += w; if set.contains(k) { yes += w; } }
        yes * 3 > all * 2
    }
}
impl Quorum<Never> for () { fn has(&self, s: &Never) -> bool { match *s {} } fn reached(&self, _: &BTreeSet<Never>) -> bool { true } }

impl<A: Ord + Clone, B: Ord + Clone, V: Clone> Votes<A, B, V> {
    fn contains(&self, s: &Signer<A, B>) -> bool { match s { Signer::First(a) => self.first.contains_key(a), Signer::Second(b) => self.second.contains_key(b) } }
    fn insert(&mut self, s: Signer<A, B>, v: &V) -> Option<V> { match s { Signer::First(a) => self.first.insert(a, v.clone()), Signer::Second(b) => self.second.insert(b, v.clone()) } }
    fn quorum(&self, a: &impl Quorum<A>, b: &impl Quorum<B>) -> bool {
        a.reached(&self.first.iter().map(|(k, _)| k.clone()).collect()) && b.reached(&self.second.iter().map(|(k, _)| k.clone()).collect())
    }
}
pub enum Status<D> { Done(D), Open }
pub struct Record<D, A, B, V> { votes: L1Map<D, Votes<A, B, V>>, status: Status<D> }
impl<D, A, B, V> Default for Record<D, A, B, V> { fn default() -> Self { Self { votes: L1Map::default(), status: Status::Open } } }
impl<D, A, B, V> Record<D, A, B, V> { fn done(&self) -> Option<&D> { match &self.status { Status::Done(d) => Some(d), Status::Open => None } } }

#[repr(C)]
pub struct Tracker<K, D, A, B, V> { head: [u64; 3], map: L1Map<K, Record<D, A, B, V>> }
const MAX: usize = 2200;

impl<K: Ord + Clone, D: Ord + Clone, A: Ord + Clone, B: Ord + Clone, V: Clone> Tracker<K, D, A, B, V> {
    pub fn add(&mut self, key: K, digest: D, signers: &Signers<A, B>, value: &V, qa: &impl Quorum<A>, qb: &impl Quorum<B>) -> Option<Votes<A, B, V>> {
        let mut result = None;
        let all = signers.first.clone().into_iter().map(Signer::First).chain(signers.second.clone().into_iter().map(Signer::Second));
        for signer in all {
            if let Some(v) = self.add_one(key.clone(), digest.clone(), signer, value, qa, qb) { result = Some(v); }
        }
        if self.map.len().saturating_mul(2) > MAX {
            let _oldest: Vec<&K> = self.map.iter().take(10).map(|(k, _)| k).collect();
        }
        result
    }
    fn count(&self, signer: &Signer<A, B>) -> usize {
        self.map.iter().map(|(_, r)| {
            let done = r.done();
            r.votes.iter().filter(|(d, _)| Some(*d) != done).filter(|(_, v)| v.contains(signer)).count()
        }).sat_sum()
    }
    fn add_one(&mut self, key: K, digest: D, signer: Signer<A, B>, value: &V, qa: &impl Quorum<A>, qb: &impl Quorum<B>) -> Option<Votes<A, B, V>> {
        let known = match &signer { Signer::First(a) => qa.has(a), Signer::Second(b) => qb.has(b) };
        if !known { return None; }
        let mut seen = false;
        if let Some(r) = self.map.get(&key) {
            if let Some(d) = r.done() { if *d != digest { return None; } }
            seen = r.votes.contains_key(&digest);
        }
        if !seen && self.count(&signer) >= MAX { return None; }
        let record = self.map.entry(key).or_default();
        let _conflict = !record.votes.is_empty() && !record.votes.contains_key(&digest);
        let votes = record.votes.entry(digest.clone()).or_default();
        if record.status.open() {
            let before = votes.quorum(qa, qb);
            votes.insert(signer, value);
            if !before && votes.quorum(qa, qb) { record.status = Status::Done(digest); return Some(votes.clone()); }
        } else { votes.insert(signer, value); }
        None
    }
}
impl<D> Status<D> { fn open(&self) -> bool { matches!(self, Self::Open) } }

impl Quorum<Digest> for BTreeSet<Digest> { fn has(&self, s: &Digest) -> bool { self.contains(s) } fn reached(&self, set: &BTreeSet<Digest>) -> bool { set.len() * 3 > self.len() * 2 } }
type T2 = Tracker<u64, Digest, Address, Address, Time>;
type T3 = Tracker<Address, Digest, Digest, Address, [u64; 9]>;
type T4 = Tracker<Address, (), Address, Address, Time>;
#[inline(never)]
fn add2(t: &mut T2, k: u64, d: Digest, s: &Signers<Address, Address>, v: &Time, q: &L1Map<Address, u64>) -> Option<Votes<Address, Address, Time>> { t.add(k, d, s, v, q, q) }
#[inline(never)]
fn add3(t: &mut T3, k: Address, d: Digest, s: &Signers<Digest, Address>, v: &[u64; 9], q: &L1Map<Address, u64>, r: &BTreeSet<Digest>) -> Option<Votes<Digest, Address, [u64; 9]>> { t.add(k, d, s, v, r, q) }
#[inline(never)]
fn add4(t: &mut T4, k: Address, s: &Signers<Address, Address>, v: &Time, q: &L1Map<Address, u64>) -> Option<Votes<Address, Address, Time>> { t.add(k, (), s, v, q, q) }
type T = Tracker<Address, (), Address, Never, Time>;
#[inline(never)]
fn add(t: &mut T, k: Address, s: &Signers<Address, Never>, v: &Time, q: &L1Map<Address, u64>) -> Option<Votes<Address, Never, Time>> { t.add(k, (), s, v, q, &()) }
#[inline(never)]
fn touch(m: &mut L1Map<Address, Time>, a: Address, v: Time) -> u32 { m.entry(a).or_insert(v).secs }
#[inline(never)]
fn get(t: &T, k: &Address) -> usize { t.map.get(k).map_or(0, |r| r.votes.len()) }
fn main() {
    black_box(add2 as fn(&mut T2, u64, Digest, &Signers<Address, Address>, &Time, &L1Map<Address, u64>) -> Option<Votes<Address, Address, Time>>);
    black_box(add3 as fn(&mut T3, Address, Digest, &Signers<Digest, Address>, &[u64; 9], &L1Map<Address, u64>, &BTreeSet<Digest>) -> Option<Votes<Digest, Address, [u64; 9]>>);
    black_box(add4 as fn(&mut T4, Address, &Signers<Address, Address>, &Time, &L1Map<Address, u64>) -> Option<Votes<Address, Address, Time>>);
    black_box(touch as fn(&mut L1Map<Address, Time>, Address, Time) -> u32);
    let mut t = T { head: [0; 3], map: L1Map::default() };
    let who = |n: u8| black_box(Address([n; 20]));
    let mut weights = L1Map::default();
    for n in 1..=3 { weights.insert(who(n), 10u64); }
    weights.insert(who(4), 1);
    let v = Time { date: NonZeroI32::new(5).unwrap(), secs: 1, frac: 2 };
    let mut vote = |n: u8| add(&mut t, who(9), &Signers { first: Some(who(n)), second: None }, &v, &weights).map(|r| r.first.len());
    assert_eq!(vote(7), None); // not a validator
    assert_eq!(vote(1), None);
    assert_eq!(vote(2), None); // 20 * 3 <= 31 * 2
    assert_eq!(vote(4), Some(3)); // 21 * 3 > 31 * 2
    assert_eq!(vote(3), None); // reported once
    assert_eq!((t.head, get(&t, &who(9)), get(&t, &who(8))), ([0; 3], 1, 0));
    println!("ok");
}
