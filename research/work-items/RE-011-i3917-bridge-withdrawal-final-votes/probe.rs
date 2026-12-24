//! Node #115 `0x368c5b0`: records one vote on a final withdrawal.
//!
//! Five instances of one generic signature tracker. Only `a368c5b0` is claimed
//! here. Three others are matched by earlier packets, and `a368d380` does not
//! match yet. All five stay because they decide what rustc inlines.
use base::{Address, Digest, L1Map, SatSum};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::alloc::{GlobalAlloc, Layout};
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
    #[derive(Clone, Copy)]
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
        key: &K,
        digest: &D,
        signers: Signers<A, B>,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<(L1Map<A, V>, L1Map<B, V>, D)> {
        self.add_all(key, digest, signers, value, qa, qb)
    }
    fn add_all(
        &mut self,
        key: &K,
        digest: &D,
        signers: impl Set<A = A, B = B>,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<(L1Map<A, V>, L1Map<B, V>, D)> {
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
    ) -> Option<(L1Map<A, V>, L1Map<B, V>, D)> {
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
            record.status = Status::Done(d);
            let value = match &record.status {
                Status::Done(x) => x.clone(),
                Status::Open => unreachable!(),
            };
            return Some((
                {
                    let m = votes.first.clone();
                    m
                },
                votes.second.clone(),
                value,
            ));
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
        Text(String) = 62,
        Name(String) = 82,
        Pair(u64, String) = 215,
        Rows(String, Vec<[u64; 2]>) = 261,
        Nested(u64, Inner) = 352,
        Boxed(Box<dyn std::error::Error + Send + Sync>) = 126,
        MissingEpoch = 0x9b,
        Last = 417,
    }
    pub enum Inner { A(String), B(u64, String), C(Box<dyn std::error::Error + Send + Sync>), D(Option<std::sync::Arc<[u8]>>), E }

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

// The outer projection discards the key. A decided record can still have
// outstanding votes for other payloads.
pub mod tally {
    use super::*;

    pub fn count<K: Ord, D: Ord, A: Ord + Clone, B: Ord + Clone, V: Clone>(
        records: &L1Map<K, Record<D, A, B, V>>,
        voter: &Signer<A, B>,
    ) -> usize {
        records
            .iter()
            .map(|(_, record)| record)
            .map(|record| {
                let decision = record.done();
                record
                    .votes
                    .iter()
                    .filter(|(payload, voters)| {
                        decision != Some(*payload) && voters.contains(voter)
                    })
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

type SetVotes = Tracker<u64, (), Digest, NoVoter, (), ()>;
type SetSignatures = Tracker<u64, (), Digest, NoVoter, Signature, ()>;
type WithdrawSignatures = Tracker<WithdrawKey, Payload, Digest, NoVoter, Signature, ()>;
type DepositVotes = Tracker<EventKey, Payload, Digest, Address, (), Share>;

#[no_mangle]
#[inline(never)]
fn a368b9d0(
    t: &mut SetVotes,
    k: u64,
    s: &Voter,
    q: &Sets,
    _n: u64,
) -> Option<(L1Map<Digest, ()>, L1Map<NoVoter, ()>, ())> {
    t.add(&k, &(), *s, &(), q, &())
}
#[no_mangle]
#[inline(never)]
fn a368e2e0(
    t: &mut SetSignatures,
    k: u64,
    s: Signers<Digest, NoVoter>,
    v: &Signature,
    q: &Sets,
) -> Option<(L1Map<Digest, Signature>, L1Map<NoVoter, Signature>, ())> {
    t.add(&k, &(), s, v, q, &())
}
#[no_mangle]
#[inline(never)]
fn a368acd0(
    t: &mut WithdrawSignatures,
    k: WithdrawKey,
    d: Payload,
    s: Signers<Digest, NoVoter>,
    v: &Signature,
    q: &Sets,
) -> Option<(L1Map<Digest, Signature>, L1Map<NoVoter, Signature>, Payload)> {
    t.add(&k, &d, s, v, q, &())
}
#[no_mangle]
#[inline(never)]
fn a368d380(
    t: &mut DepositVotes,
    k: &EventKey,
    d: &Payload,
    s: &Signers<Digest, Address>,
    q: &Sets,
    m: &&BTreeSet<Address>,
) -> Option<(L1Map<Digest, ()>, L1Map<Address, ()>, Payload)> {
    t.add(k, d, *s, &(), q, m)
}
type FinalVotes = Tracker<WithdrawKey, Digest, Digest, NoVoter, (), ()>;

#[no_mangle]
#[inline(never)]
fn a368c5b0(
    tracker: &mut FinalVotes,
    key: &WithdrawKey,
    value: &Digest,
    signer: &Voter,
    sets: &Sets,
    _n: u64,
) -> Option<(L1Map<Digest, ()>, L1Map<NoVoter, ()>, Digest)> {
    tracker.add(key, value, *signer, &(), sets, &())
}
fn main() {
    black_box(a368c5b0 as *const ());
    black_box(Sets::has_quorum as fn(&Sets, u64, &BTreeSet<Digest>) -> bool);
    black_box((a368b9d0 as *const (), a368e2e0 as *const (), a368acd0 as *const (), a368d380 as *const ()));
}
pub type Voter = Signers<Digest, NoVoter>;

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: WithdrawKey = WithdrawKey { user: Address([7; 20]), nonce: 1 };

    /// The stand-in quorum needs four voters.
    fn sets(tree: bool) -> Sets {
        let rows = (0..9).map(|i| (Digest([i; 32]), Profile([0; 9])));
        let profiles = if tree {
            L1Map::Large(rows.collect())
        } else {
            L1Map::Small(rows.collect())
        };
        let mut by_epoch = L1Map::default();
        by_epoch.insert(5, EpochSet { profiles, tail: [0; 2] });
        Sets { by_epoch, mid: [0; 7], epoch: 5 }
    }

    fn tracker() -> FinalVotes {
        Tracker { head: [0; 3], map: L1Map::default(), rule: () }
    }

    fn voter(i: u8) -> Voter {
        Signers { first: Some(Digest([i; 32])), second: None }
    }

    fn cast(t: &mut FinalVotes, s: &Sets, k: &WithdrawKey, v: u8, i: u8) -> Option<(usize, usize, Digest)> {
        a368c5b0(t, k, &Digest([v; 32]), &voter(i), s, 0).map(|(a, b, d)| (a.len(), b.len(), d))
    }

    #[test]
    fn layout() {
        assert_eq!(std::mem::size_of::<WithdrawKey>(), 32);
        assert_eq!(std::mem::offset_of!(FinalVotes, map), 0x18);
        assert_eq!(std::mem::offset_of!(FinalVotes, rule), 0x38);
        assert_eq!(std::mem::offset_of!(Sets, epoch), 0x58);
    }

    #[test]
    fn fourth_vote_decides_once() {
        for tree in [false, true] {
            let (s, mut t) = (sets(tree), tracker());
            for i in 0..3 {
                assert_eq!(cast(&mut t, &s, &KEY, 1, i), None);
            }
            // A repeated voter does not count twice.
            assert_eq!(cast(&mut t, &s, &KEY, 1, 2), None);
            assert_eq!(cast(&mut t, &s, &KEY, 1, 3), Some((4, 0, Digest([1; 32]))));
            // A later vote is stored but reports nothing.
            assert_eq!(cast(&mut t, &s, &KEY, 1, 4), None);
            let votes = &t.map.get(&KEY).unwrap().votes;
            assert_eq!(votes.get(&Digest([1; 32])).unwrap().first.len(), 5);
            // Votes for another value are ignored once decided.
            assert_eq!(cast(&mut t, &s, &KEY, 2, 5), None);
            assert_eq!(t.map.get(&KEY).unwrap().votes.len(), 1);
        }
    }

    #[test]
    fn values_and_keys_are_counted_apart() {
        let (s, mut t) = (sets(false), tracker());
        let other = WithdrawKey { nonce: 2, ..KEY };
        for i in 0..3 {
            assert_eq!(cast(&mut t, &s, &KEY, 1, i), None);
            assert_eq!(cast(&mut t, &s, &KEY, 2, i + 3), None);
            assert_eq!(cast(&mut t, &s, &other, 1, i), None);
        }
        assert_eq!(cast(&mut t, &s, &KEY, 2, 6), Some((4, 0, Digest([2; 32]))));
        assert_eq!(cast(&mut t, &s, &other, 1, 7), Some((4, 0, Digest([1; 32]))));
    }

    #[test]
    fn unknown_voters_and_epochs_leave_no_trace() {
        let (mut s, mut t) = (sets(true), tracker());
        assert_eq!(cast(&mut t, &s, &KEY, 1, 200), None);
        assert!(t.map.is_empty());
        s.epoch = 6;
        assert_eq!(cast(&mut t, &s, &KEY, 1, 0), None);
        assert!(t.map.is_empty());
        assert!(a368c5b0(&mut t, &KEY, &Digest([1; 32]), &Signers { first: None, second: None }, &s, 0).is_none());
    }

    #[test]
    fn open_votes_per_voter_are_limited() {
        let (s, mut t) = (sets(false), tracker());
        for nonce in 0..MAX as u64 {
            cast(&mut t, &s, &WithdrawKey { nonce, ..KEY }, 1, 0);
        }
        assert_eq!(t.map.len(), MAX);
        let next = WithdrawKey { nonce: MAX as u64, ..KEY };
        cast(&mut t, &s, &next, 1, 0);
        assert_eq!(t.map.len(), MAX);
        // An entry that exists still takes the vote, and other voters are free.
        cast(&mut t, &s, &next, 1, 1);
        assert_eq!(t.map.len(), MAX + 1);
        cast(&mut t, &s, &next, 1, 0);
        assert_eq!(t.map.get(&next).unwrap().votes.get(&Digest([1; 32])).unwrap().first.len(), 2);
    }
}
