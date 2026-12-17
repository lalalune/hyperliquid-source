use base::{Address, L1Map, SatSum, Time};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::num::NonZeroI32;
struct J;
#[inline(always)]
fn fl(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for J {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = fl(l);
        if f == 0 {
            base::je_malloc(l.size())
        } else {
            base::je_mallocx(l.size(), f)
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        base::je_sdallocx(p, l.size(), fl(l))
    }
}
#[global_allocator]
static G: J = J;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Never {}

pub mod signer {
    pub struct It<I>(pub I);
    impl<I: Iterator> Iterator for It<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<I::Item> {
            self.0.next()
        }
    }
    pub trait Set {
        type A;
        type B;
        fn all(&mut self) -> impl Iterator<Item = Signer<Self::A, Self::B>>;
    }
    impl<A, B> Set for Signers<A, B> {
        type A = A;
        type B = B;
        fn all(&mut self) -> impl Iterator<Item = Signer<A, B>> {
            It(self
                .first
                .take()
                .map(Signer::First)
                .into_iter()
                .chain(self.second.take().map(Signer::Second)))
        }
    }
    #[derive(Clone)]
    pub enum Signer<A, B> {
        First(A),
        Second(B),
    }
    pub struct Signers<A, B> {
        pub first: Option<A>,
        pub second: Option<B>,
    }
}
pub use signer::*;
pub struct Votes<A, B, V> {
    first: L1Map<A, V>,
    second: L1Map<B, V>,
}
impl<A, B, V> Default for Votes<A, B, V> {
    fn default() -> Self {
        Self {
            first: L1Map::default(),
            second: L1Map::default(),
        }
    }
}
impl<A: Clone, B: Clone, V: Clone> Clone for Votes<A, B, V> {
    fn clone(&self) -> Self {
        Self {
            first: {
                let m = self.first.clone();
                m
            },
            second: self.second.clone(),
        }
    }
}

pub trait Quorum<S> {
    fn has(&self, s: &S) -> bool;
    fn reached(&self, set: &BTreeSet<S>) -> bool;
}
impl Quorum<Address> for L1Map<Address, u64> {
    fn has(&self, s: &Address) -> bool {
        self.contains_key(s)
    }
    #[inline(never)]
    fn reached(&self, set: &BTreeSet<Address>) -> bool {
        let (mut yes, mut all) = (0u64, 0u64);
        for (k, w) in self.iter() {
            all += w;
            if set.contains(k) {
                yes += w;
            }
        }
        yes * 3 > all * 2
    }
}
impl Quorum<Never> for () {
    fn has(&self, s: &Never) -> bool {
        match *s {}
    }
    fn reached(&self, _: &BTreeSet<Never>) -> bool {
        true
    }
}

impl<A: Ord + Clone, B: Ord + Clone, V: Clone> Votes<A, B, V> {
    fn contains(&self, s: &Signer<A, B>) -> bool {
        match s {
            Signer::First(a) => self.first.contains_key(a),
            Signer::Second(b) => self.second.contains_key(b),
        }
    }
    fn quorum(&self, a: &impl Quorum<A>, b: &impl Quorum<B>) -> bool {
        a.reached(&self.first.iter().map(|(k, _)| k.clone()).collect())
            && b.reached(&self.second.iter().map(|(k, _)| k.clone()).collect())
    }
}
pub enum Status<D> {
    Done(D),
    Open,
}
pub struct Record<D, A, B, V> {
    status: Status<D>,
    votes: L1Map<D, Votes<A, B, V>>,
}
impl<D, A, B, V> Default for Record<D, A, B, V> {
    fn default() -> Self {
        Self {
            status: Status::Open,
            votes: L1Map::default(),
        }
    }
}
impl<D, A, B, V> Record<D, A, B, V> {
    fn done(&self) -> Option<&D> {
        match &self.status {
            Status::Done(d) => Some(d),
            Status::Open => None,
        }
    }
}

#[repr(C)]
pub struct Tracker<K, D, A, B, V> {
    head: [u64; 3],
    map: L1Map<K, Record<D, A, B, V>>,
}
const MAX: usize = 2200;

impl<K: Ord + Clone, D: Ord + Clone, A: Ord + Clone, B: Ord + Clone, V: Clone> Tracker<K, D, A, B, V> {
    pub fn add(
        &mut self,
        key: K,
        digest: D,
        signers: Signers<A, B>,
        value: &V,
        qa: &impl Quorum<A>,
        qb: &impl Quorum<B>,
    ) -> Option<Votes<A, B, V>> {
        self.add_all(key, digest, signers, value, qa, qb)
    }
    fn add_all(
        &mut self,
        key: K,
        digest: D,
        signers: impl Set<A = A, B = B>,
        value: &V,
        qa: &impl Quorum<A>,
        qb: &impl Quorum<B>,
    ) -> Option<Votes<A, B, V>> {
        let mut x = signers;
        let mut result = None;
        for signer in x.all() {
            let r = self.add_one(&key, &digest, signer, value, qa, qb);
            if r.is_some() {
                if let Some(_old) = std::mem::replace(&mut result, r) {
                    continue;
                }
            }
        }
        if {
            let n = self.map.len();
            n.checked_add(n)
        }
        .map_or(true, |n| n > MAX)
        {
            let _oldest: Vec<&K> = self.map.iter().take(10).map(|(k, _)| k).collect();
        }
        result
    }
    fn count(&self, signer: &Signer<A, B>) -> usize {
        self.map
            .iter()
            .map(|(_, r)| {
                let done = r.done();
                r.votes
                    .iter()
                    .filter(|(d, _)| Some(*d) != done)
                    .filter(|(_, v)| v.contains(signer))
                    .count()
            })
            .sat_sum()
    }
    fn add_one(
        &mut self,
        key: &K,
        digest: &D,
        signer: Signer<A, B>,
        value: &V,
        qa: &impl Quorum<A>,
        qb: &impl Quorum<B>,
    ) -> Option<Votes<A, B, V>> {
        let k = key.clone();
        let s = signer.clone();
        let known = match &s {
            Signer::First(a) => qa.has(a),
            Signer::Second(b) => qb.has(b),
        };
        if !known {
            return None;
        }
        let seen = match self.map.get(&k) {
            Some(r) => {
                if let Some(d) = r.done() {
                    if d != digest {
                        return None;
                    }
                }
                r.votes.contains_key(digest)
            }
            None => false,
        };
        if !seen && self.count(&signer) >= MAX {
            return None;
        }
        let record = self.map.entry(key.clone()).or_default();
        let _conflict = !record.votes.is_empty() && !record.votes.contains_key(digest);
        let votes = record.votes.entry(digest.clone()).or_default();
        let before = !record.status.open() || votes.quorum(qa, qb);
        let v = value.clone();
        match signer {
            Signer::First(a) => {
                votes.first.insert(a, v);
            }
            Signer::Second(b) => {
                votes.second.insert(b, v);
            }
        }
        if !before && votes.quorum(qa, qb) {
            record.status = Status::Done(digest.clone());
            return Some(votes.clone());
        }
        None
    }
}
impl<D> Status<D> {
    fn open(&self) -> bool {
        !matches!(self, Self::Done(_))
    }
}

type T = Tracker<Address, (), Address, Never, Time>;
#[inline(never)]
fn add(
    t: &mut T,
    k: Address,
    s: Signers<Address, Never>,
    v: &Time,
    q: &L1Map<Address, u64>,
) -> Option<Votes<Address, Never, Time>> {
    t.add(k, (), s, v, q, &())
}
#[inline(never)]
fn touch(m: &mut L1Map<Address, Time>, a: Address, v: Time) -> u32 {
    m.entry(a).or_insert(v).secs
}
#[inline(never)]
fn get(t: &T, k: &Address) -> usize {
    t.map.get(k).map_or(0, |r| r.votes.len())
}
fn main() {
    black_box(touch as fn(&mut L1Map<Address, Time>, Address, Time) -> u32);
    let mut t = T {
        head: [0; 3],
        map: L1Map::default(),
    };
    let key = black_box(Address([9; 20]));
    let mut q = L1Map::default();
    for i in 1..=3 {
        q.insert(Address([i; 20]), 5u64);
    }
    let v = Time {
        date: NonZeroI32::new(5).unwrap(),
        secs: 1,
        frac: 2,
    };
    let mut vote = |signer: Option<u8>| {
        let first = signer.map(|i| Address([i; 20]));
        let r = add(&mut t, key, Signers { first, second: None }, &v, &q);
        (r.map(|votes| votes.first.len()), get(&t, &key), t.map.len())
    };
    // No signer and an unknown signer leave the tracker unchanged.
    assert_eq!(vote(None), (None, 0, 0));
    assert_eq!(vote(Some(7)), (None, 0, 0));
    // Two of three equal weights are not more than two thirds; the third vote returns the set once.
    assert_eq!(vote(Some(1)), (None, 1, 1));
    assert_eq!(vote(Some(1)), (None, 1, 1));
    assert_eq!(vote(Some(2)), (None, 1, 1));
    assert_eq!(vote(Some(3)), (Some(3), 1, 1));
    assert_eq!(vote(Some(3)), (None, 1, 1));
    println!("ok {:?}", t.head);
}
