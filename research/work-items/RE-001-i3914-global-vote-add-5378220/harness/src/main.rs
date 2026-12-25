//! One signature tracker, five instances. `vote_add` is #115 0x5378220: K = (), V = (), digest VoteGlobalAction.
//! a368acd0 (withdrawal signatures), a368b9d0 and a368e2e0 (validator set) are matched siblings kept as controls.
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
    #[derive(Clone, Copy)]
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

impl<K: Ord + Clone, D: Ord + Clone, A: Ord + Copy, B: Ord + Copy, V: Clone, R>
    Tracker<K, D, A, B, V, R>
{
    pub fn add(
        &mut self,
        key: K,
        digest: D,
        signers: Signers<A, B>,
        value: V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<Won<A, B, V, D>> {
        self.add_all(key, digest, signers, value, qa, qb)
    }
    fn add_all(
        &mut self,
        key: K,
        digest: D,
        signers: Signers<A, B>,
        value: V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<Won<A, B, V, D>> {
        let mut x = signers;
        let mut result = None;
        for signer in x
            .first
            .take()
            .map(Signer::First)
            .into_iter()
            .chain(x.second.take().map(Signer::Second))
        {
            let r = self.add_one(signer, digest.clone(), key.clone(), &value, qa, qb);
            if let Some(w) = r {
                if let Some(_old) = result.replace(w) {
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
    ) -> Option<Won<A, B, V, D>> {
        let known = match signer {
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
        if !seen && count(&self.map, &signer) >= MAX {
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
            let w = Won {
                digest: d,
                first: {
                    let m = votes.first.clone();
                    m
                },
                second: votes.second.clone(),
            };
            return Some(w);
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
    rule.0 == 0.0
        || set
            .iter()
            .copied()
            .map(|a| all.contains(&a) as usize)
            .sum::<usize>() as f64
            > rule.0 * all.len() as f64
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
        Last = 417,
    }
    impl Sets {
        #[inline(always)]
        pub fn at(&self, epoch: u64) -> Result<&EpochSet, Failure> {
            self.by_epoch
                .get(&epoch)
                .ok_or_else(|| Failure::MissingEpoch)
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
            self.at(self.epoch)
                .map_or(false, |set| set.profiles.contains_key(&s))
        }
        fn reached(&self, _: &R, set: &BTreeSet<Digest>) -> bool {
            self.has_quorum(self.epoch, set)
        }
    }
}
pub use sets::*;

// The outer projection discards the key. A decided record can still have
// outstanding votes for other payloads.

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
    s: Signers<Digest, NoVoter>,
    q: &Sets,
) -> Option<Won<Digest, NoVoter, (), ()>> {
    t.add(k, (), s, (), q, &())
}
#[no_mangle]
#[inline(never)]
fn a368e2e0(
    t: &mut SetSignatures,
    k: u64,
    s: Signers<Digest, NoVoter>,
    v: &Signature,
    q: &Sets,
) -> Option<Won<Digest, NoVoter, Signature, ()>> {
    t.add(k, (), s, v.clone(), q, &())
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
) -> Option<Won<Digest, NoVoter, Signature, Payload>> {
    t.add(k, d, s, v.clone(), q, &())
}
#[no_mangle]
pub static S_A368D380: fn(
    &mut DepositVotes,
    EventKey,
    Payload,
    Signers<Digest, Address>,
    (),
    &Sets,
    &&'static BTreeSet<Address>,
) -> Option<Won<Digest, Address, (), Payload>> = DepositVotes::add;
mod action;
mod vl1;
pub use action::VoteGlobalAction;
pub struct StakeSets(pub [u64; 12]);
impl Quorum<Digest, Share> for StakeSets {
    #[inline]
    fn has(&self, s: Digest) -> bool {
        base::stake_has(&self.0, &s)
    }
    #[inline]
    fn reached(&self, _: &Share, set: &BTreeSet<Digest>) -> bool {
        base::stake_quorum(&self.0, self.0[11], set)
    }
}
impl Quorum<Address, Share> for BTreeSet<Address> {
    #[inline]
    fn has(&self, s: Address) -> bool {
        self.contains(&s)
    }
    #[inline]
    fn reached(&self, r: &Share, set: &BTreeSet<Address>) -> bool {
        base::ext_share(&r.0, self, set)
    }
}
type VoteTracker = Tracker<(), VoteGlobalAction, Digest, Address, (), Share>;
pub mod vo {
    use super::*;
    #[inline(never)]
    pub fn vote_add(
        t: &mut VoteTracker,
        d: VoteGlobalAction,
        s: Signers<Digest, Address>,
        qa: &StakeSets,
        qb: &BTreeSet<Address>,
    ) -> Option<VoteGlobalAction> {
        t.add((), d, s, (), qa, qb).map(|w| w.digest)
    }
}
fn main() {
    black_box(vo::vote_add as *const ());
    black_box(Sets::has_quorum as fn(&Sets, u64, &BTreeSet<Digest>) -> bool);
    black_box((
        a368b9d0 as *const (),
        a368e2e0 as *const (),
        a368acd0 as *const (),
        S_A368D380 as *const (),
    ));
}

/// What a vote that reaches the quorum returns: the agreed value and both vote maps, side by side.
#[allow(dead_code)]
pub struct Won<A, B, V, D> {
    digest: D,
    first: L1Map<A, V>,
    second: L1Map<B, V>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub base_types::Address);
