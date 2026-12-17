use base::{Address, Digest, L1Map, SatSum};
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
            It(self.first.take().map(Signer::First).into_iter().chain(self.second.take().map(Signer::Second)))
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
    #[inline(always)]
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
    ) -> Option<(Votes<A, B, V>, D)> {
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
    ) -> Option<(Votes<A, B, V>, D)> {
        let mut x = signers;
        let mut result = None;
        for signer in x.all() {
            let r = self.add_one(signer, digest.clone(), key.clone(), value, qa, qb);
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
        signer: Signer<A, B>,
        d: D,
        k: K,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<(Votes<A, B, V>, D)> {
        let known = match signer.clone() {
            Signer::First(a) => qa.has(a),
            Signer::Second(b) => qb.has(b),
        };
        if !known {
            return None;
        }
        let seen = match self.map.get(&k) {
            Some(r) => {
                if let Some(done) = r.done() {
                    if *done != d {
                        return None;
                    }
                }
                r.votes.contains_key(&d)
            }
            None => false,
        };
        if !seen && tally::count(&self.map, &signer) >= MAX {
            return None;
        }
        let record = self.map.entry(k.clone()).or_default();
        let _conflict = !record.votes.is_empty() && !record.votes.contains_key(&d);
        let votes = record.votes.entry(d.clone()).or_default();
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
            record.status = Status::Done(d.clone());
            let votes = votes.clone();
            return Some((votes, d));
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
    rule.0 == 0.0 || set.iter().copied().map(|a| all.contains(&a) as usize).sum::<usize>() as f64 > rule.0 * all.len() as f64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}
impl<R> Quorum<NoVoter, R> for () {
    fn has(&self, s: NoVoter) -> bool {
        match s {}
    }
    fn reached(&self, _: &R, _: &BTreeSet<NoVoter>) -> bool {
        true
    }
}

pub mod sets {
    use super::*;
    pub struct Profile(pub [u64; 9]);
    pub struct EpochSet {
        pub profiles: L1Map<Digest, Profile>,
        pub tail: [u64; 2],
    }
    #[repr(C)]
    pub struct Sets {
        pub by_epoch: L1Map<u64, EpochSet>,
        pub mid: [u64; 7],
        pub epoch: u64,
    }
    #[repr(u16)]
    pub enum Failure {
        Wide([u128; 6]) = 0,
        Text(String) = 4,
        Words(Vec<u64>) = 1,
        Map(std::collections::BTreeMap<u64, String>) = 2,
        Many(Vec<String>) = 3,
        MissingEpoch = 0x9b,
        AlreadyStarted = 0x9e,
        Last = 417,
    }
    impl Sets {
        #[inline(always)]
        pub fn at(&self, epoch: u64) -> Result<&EpochSet, Failure> {
            self.by_epoch.get(&epoch).ok_or_else(|| Failure::MissingEpoch)
        }
        #[inline(never)]
        pub fn has_quorum(&self, epoch: u64, voters: &BTreeSet<Digest>) -> bool {
            let (head, epoch, count) = black_box((self.mid[0], epoch, voters.len()));
            assert_ne!(head, epoch);
            count > 3
        }
    }
    impl<R> Quorum<Digest, R> for Sets {
        #[inline(always)]
        fn has(&self, s: Digest) -> bool {
            self.at(self.epoch).map_or(false, |set| set.profiles.contains_key(&s))
        }
        fn reached(&self, _: &R, set: &BTreeSet<Digest>) -> bool {
            self.has_quorum(self.epoch, set)
        }
    }
}
pub use sets::*;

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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventKey {
    pub block_number: u64,
    pub t: u64,
    pub event: Event,
    pub log_index: u64,
    pub tx_hash: Digest,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Payload {
    pub user: Address,
    pub usd: u64,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawKey {
    pub user: Address,
    pub nonce: u64,
}
#[derive(Clone, Copy)]
pub struct Signature(pub [u64; 9]);

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
impl Clone for Hash {
    fn clone(&self) -> Self {
        let mut copy = Hash([0; 32]);
        copy.0.copy_from_slice(&self.0);
        copy
    }
}


impl<K: Ord + Clone, D: Ord + Clone, A: Ord + Clone, B: Ord + Clone, V: Clone, R> Tracker<K, D, A, B, V, R> {
    pub fn start(&mut self, key: K, digest: D) -> Result<(), Failure> {
        if let base::Entry::Vacant(entry) = self.map.entry(key) {
            entry.insert(Record {
                status: Status::Open,
                votes: L1Map::from_iter({
                    let mut votes = std::collections::BTreeMap::new();
                    votes.insert(digest, Votes::default());
                    votes
                }),
            });
            Ok(())
        } else {
            Err(Failure::AlreadyStarted)
        }
    }
}
type SetSignatures = Tracker<u64, (), Digest, NoVoter, Signature, ()>;
type WithdrawSignatures = Tracker<WithdrawKey, Payload, Digest, NoVoter, Signature, ()>;
#[no_mangle]
#[inline(never)]
fn a3688f90(t: &mut SetSignatures, k: u64) -> Result<(), Failure> {
    t.start(k, ())
}
#[no_mangle]
#[inline(never)]
fn a3689150(t: &mut WithdrawSignatures, k: WithdrawKey, d: Payload) -> Result<(), Failure> {
    t.start(k, d)
}
fn main() {
    black_box((a3688f90 as *const (), a3689150 as *const ()));
}
