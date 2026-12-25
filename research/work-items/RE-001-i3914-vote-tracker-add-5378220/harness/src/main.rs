//! Five instances of one signature tracker of node #115. a537b870 (signatures over a hash), a368d380 (deposit votes),
//! a368acd0 (withdrawal signatures) and a368e2e0 (validator set signatures) equal their #115 functions outside
//! relocation fields. a5378220 (votes on a VoteGlobalAction) does not: its extent differs.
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
    #[derive(Clone)]
    pub enum Signer<A, B> {
        First(A),
        Second(B),
    }
    #[derive(Clone)]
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

/// What a vote that reaches the quorum returns: the agreed value and both vote maps, side by side.
#[allow(dead_code)]
pub struct Agreed<A, B, V, D> {
    digest: D,
    first: L1Map<A, V>,
    second: L1Map<B, V>,
}

impl<A: Clone, B: Clone, V: Clone> Votes<A, B, V> {
    #[inline(always)]
    fn agreed<D>(&self, digest: D) -> Agreed<A, B, V, D> {
        Agreed {
            digest,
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

impl<K: Ord + Copy, D: Ord + Clone, A: Ord + Copy, B: Ord + Copy, V: Clone, R> Tracker<K, D, A, B, V, R> {
    pub fn add(
        &mut self,
        key: K,
        digest: D,
        signers: Signers<A, B>,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<Agreed<A, B, V, D>> {
        self.add_all(key, digest, signers, value, qa, qb)
    }
    fn add_all(
        &mut self,
        key: K,
        digest: D,
        signers: Signers<A, B>,
        value: &V,
        qa: &impl Quorum<A, R>,
        qb: &impl Quorum<B, R>,
    ) -> Option<Agreed<A, B, V, D>> {
        let mut x = signers;
        let mut result = None;
        for signer in x
            .first
            .take()
            .map(Signer::First)
            .into_iter()
            .chain(x.second.take().map(Signer::Second))
        {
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
    ) -> Option<Agreed<A, B, V, D>> {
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
            let agreed = votes.agreed(d);
            return Some(agreed);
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
        || set.iter().copied().map(|a| all.contains(&a) as usize).sum::<usize>() as f64 > rule.0 * all.len() as f64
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

type WithdrawSignatures = Tracker<WithdrawKey, Payload, Digest, NoVoter, Signature, ()>;
pub mod stake {
    use super::*;
    impl<R> Quorum<Digest, R> for base::Stakes {
        fn has(&self, s: Digest) -> bool {
            self.knows(&s)
        }
        fn reached(&self, _: &R, set: &BTreeSet<Digest>) -> bool {
            self.has_quorum(self.quorum, set)
        }
    }
}
type DepositVotes = Tracker<EventKey, Payload, Digest, Address, (), Share>;

#[no_mangle]
#[inline(never)]
fn a368acd0(
    t: &mut WithdrawSignatures,
    k: WithdrawKey,
    d: Payload,
    s: Signers<Digest, NoVoter>,
    v: &Signature,
    q: &Sets,
) -> Option<Agreed<Digest, NoVoter, Signature, Payload>> {
    t.add(k, d, s, v, q, &())
}
#[no_mangle]
#[inline(never)]
fn a368d380(
    t: &mut DepositVotes,
    k: EventKey,
    d: Payload,
    s: Signers<Digest, Address>,
    q: &Sets,
    m: &&BTreeSet<Address>,
) -> Option<Agreed<Digest, Address, (), Payload>> {
    t.add(k, d, s, &(), q, m)
}
type SetSignatures = Tracker<u64, (), Digest, NoVoter, Signature, ()>;
#[no_mangle]
#[inline(never)]
fn a368e2e0(
    t: &mut SetSignatures,
    k: u64,
    s: Signers<Digest, NoVoter>,
    v: &Signature,
    q: &Sets,
) -> Option<Agreed<Digest, NoVoter, Signature, ()>> {
    t.add(k, (), s, v, q, &())
}
type HashSignatures = Tracker<u64, Digest, Digest, Address, Signature, Share>;
#[no_mangle]
#[inline(never)]
fn a537b870(
    t: &mut HashSignatures,
    k: u64,
    d: Digest,
    s: Signers<Digest, Address>,
    v: &Signature,
    q: &base::Stakes,
    m: &&BTreeSet<Address>,
) -> Option<Agreed<Digest, Address, Signature, Digest>> {
    t.add(k, d, s, v, q, m)
}
mod action;
mod vl1;
pub use action::VoteGlobalAction;
impl Quorum<Address, Share> for BTreeSet<Address> {
    fn has(&self, s: Address) -> bool {
        self.contains(&s)
    }
    fn reached(&self, r: &Share, set: &BTreeSet<Address>) -> bool {
        base::ext_share(&r.0, self, set)
    }
}
type GlobalVotes = Tracker<(), VoteGlobalAction, Digest, Address, (), Share>;
#[no_mangle]
#[inline(never)]
fn a5378220(
    t: &mut GlobalVotes,
    d: VoteGlobalAction,
    s: Signers<Digest, Address>,
    qa: &base::Stakes,
    qb: &BTreeSet<Address>,
) -> Option<Agreed<Digest, Address, (), VoteGlobalAction>> {
    t.add((), d, s, &(), qa, qb)
}
fn main() {
    black_box(a5378220 as *const ());
    black_box(Sets::has_quorum as fn(&Sets, u64, &BTreeSet<Digest>) -> bool);
    black_box((
        a368acd0 as *const (),
        a368d380 as *const (),
        a368e2e0 as *const (),
        a537b870 as *const (),
    ));
}
