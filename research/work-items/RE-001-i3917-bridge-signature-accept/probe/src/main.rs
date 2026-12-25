use base::{Address, L1Map, SatSum};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;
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
        let mut t;
        t = self.first.take().map(Signer::First);
        let a = t.into_iter();
        t = self.second.take().map(Signer::Second);
        It(a.chain(t))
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

pub trait Quorum<S, R> {
    fn has(&self, s: S) -> bool;
    fn reached(&self, rule: &R, set: &BTreeSet<S>) -> bool;
}
impl<A: Ord + Clone, B: Ord + Clone, V: Clone> Votes<A, B, V> {
    fn contains(&self, s: &Signer<A, B>) -> bool {
        match s {
            Signer::First(a) => self.first.contains_key(a),
            Signer::Second(b) => self.second.contains_key(b),
        }
    }
    fn quorum<R>(&self, a: &impl Quorum<A, R>, r: &R, b: &impl Quorum<B, R>) -> bool {
        a.reached(r, &self.first.iter().map(|(k, _)| k.clone()).collect())
            && b.reached(r, &self.second.iter().map(|(k, _)| k.clone()).collect())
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
pub struct Tracker<K, D, A, B, V, R> {
    head: [u64; 3],
    map: L1Map<K, Record<D, A, B, V>>,
    rule: R,
}
const MAX: usize = 2200;

impl<K: Ord + Clone, D: Ord + Clone, A: Ord + Clone, B: Ord + Clone, V: Clone, R> Tracker<K, D, A, B, V, R> {
    pub fn add(
        &mut self,
        key: K,
        digest: D,
        signers: Signers<A, B>,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<Votes<A, B, V>> {
        self.add_all(key, digest, signers, value, qa, qb)
    }
    fn add_all(
        &mut self,
        key: K,
        digest: D,
        signers: impl Set<A = A, B = B>,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<Votes<A, B, V>> {
        let mut x = signers;
        let mut result = None;
        let t = x.all();
        let mut it = std::mem::ManuallyDrop::new(t);
        while let Some(signer) = it.next() {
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
    fn add_one(
        &mut self,
        key: &K,
        digest: &D,
        signer: Signer<A, B>,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<Votes<A, B, V>> {
        let k = key.clone();
        let known = match signer.clone() {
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
        if !seen && tally::count(&self.map, &signer) >= MAX {
            return None;
        }
        let record = self.map.entry(key.clone()).or_default();
        let _conflict = !record.votes.is_empty() && !record.votes.contains_key(digest);
        let votes = record.votes.entry(digest.clone()).or_default();
        let before = !record.status.open() || votes.quorum(qa, &self.rule, qb);
        let v = value.clone();
        match signer {
            Signer::First(a) => {
                votes.first.insert(a, v);
            }
            Signer::Second(b) => {
                votes.second.insert(b, v);
            }
        }
        if !before && votes.quorum(qa, &self.rule, qb) {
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

pub struct Share(pub f64);
impl Quorum<Address, Share> for &BTreeSet<Address> {
    fn has(&self, s: Address) -> bool {
        self.contains(&s)
    }
    fn reached(&self, rule: &Share, set: &BTreeSet<Address>) -> bool {
        share(rule, self, set)
    }
}
#[inline(never)]
fn share(rule: &Share, all: &&BTreeSet<Address>, set: &BTreeSet<Address>) -> bool {
    rule.0 == 0.0 || set.iter().filter(|a| all.contains(*a)).count() as f64 >= rule.0 * all.len() as f64
}

pub mod weights {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Stake(pub u64);
    #[repr(C)]
    pub struct Weights {
        pub map: L1Map<Address, Stake>,
        pub share: f64,
    }

    impl<R> Quorum<Address, R> for Weights {
        fn has(&self, s: Address) -> bool {
            self.map.contains_key(&s)
        }
        fn reached(&self, _: &R, set: &BTreeSet<Address>) -> bool {
            weigh(self, set)
        }
    }
    #[inline(never)]
    fn weigh(w: &Weights, set: &BTreeSet<Address>) -> bool {
        let (mut yes, mut all) = (0u64, 0u64);
        for (k, s) in w.map.iter() {
            all += s.0;
            if set.contains(k) {
                yes += s.0;
            }
        }
        yes as f64 > w.share * all as f64
    }
}
pub use weights::*;
pub mod tally {
    use super::*;
    pub fn count<K: Ord, D: Ord, A: Ord + Clone, B: Ord + Clone, V: Clone>(
        map: &L1Map<K, Record<D, A, B, V>>,
        signer: &Signer<A, B>,
    ) -> usize {
        map.iter()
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
}
type AddressPairTracker = Tracker<(), (), Address, Address, (), Share>;
#[inline(never)]
fn add(
    t: &mut AddressPairTracker,
    s: Signers<Address, Address>,
    q: &Weights,
    r: &&BTreeSet<Address>,
) -> Option<Votes<Address, Address, ()>> {
    t.add((), (), s, &(), q, r)
}
mod wrap {
    use super::*;
    #[inline(never)]
    pub fn accept(
        t: &mut AddressPairTracker,
        s: Signers<Address, Address>,
        q: &Weights,
        r: &&BTreeSet<Address>,
    ) -> bool {
        match add(t, s, q, r) {
            Some(_votes) => true,
            None => false,
        }
    }
}
fn main() {
    let addr = |i: u8| Address([i; 20]);
    let mut t = AddressPairTracker {
        head: [0; 3],
        map: L1Map::default(),
        rule: Share(0.5),
    };
    let mut map = L1Map::default();
    for i in 1..=3 {
        map.insert(addr(i), Stake(5));
    }
    let weights = Weights { map, share: 0.5 };
    let validators: BTreeSet<Address> = (11..=13).map(addr).collect();
    let mut vote = |first: Option<u8>, second: Option<u8>| {
        let signers = Signers {
            first: first.map(addr),
            second: second.map(addr),
        };
        let r = add(&mut t, black_box(signers), &weights, &&validators);
        black_box(wrap::accept(&mut t, black_box(Signers { first: None, second: None }), &weights, &&validators));
        (
            r.map(|votes| (votes.first.len(), votes.second.len())),
            t.map.len(),
        )
    };
    // No signer and unknown signers leave the tracker unchanged.
    assert_eq!(vote(None, None), (None, 0));
    assert_eq!(vote(Some(7), Some(1)), (None, 0));
    // Both kinds must reach their share; the vote that completes them returns the sets once.
    assert_eq!(vote(Some(1), Some(11)), (None, 1));
    assert_eq!(vote(Some(2), None), (None, 1));
    assert_eq!(vote(None, Some(12)), (Some((2, 2)), 1));
    assert_eq!(vote(Some(3), Some(13)), (None, 1));
    println!("ok {:?}", t.head);
}
