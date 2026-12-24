//! Clean-room model of the #115 HotStuff timeout quorum. MIT.
//! Only `State::on_timeouts` is matched here. `State::advance` is from the round advance packet.
//! Every other body is a stand-in, and names are inferred.
#![allow(dead_code)]
use chrono::{NaiveDateTime, TimeDelta};
use parking_lot::Mutex;
use std::{alloc::{GlobalAlloc, Layout}, collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque}, hint::black_box, pin::Pin, sync::Arc, time::Duration};
use tokio::time::{Instant, Sleep};

/// Sized jemalloc entry points under their prefixed names.
struct SizedAlloc;
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
}
unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}
#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

/// Uses a value and may panic, as the real callees may.
#[inline(never)]
fn check<T>(value: &T) {
    black_box(value);
    assert!(black_box(true));
}

/// Repeats a call, so that a stand-in is too large to inline or to share a codegen unit.
macro_rules! fill { ($e:expr) => { seven!(seven!($e)) }; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub mod map {
    use super::*;
    /// Stands for the other code of this module.
    #[inline(never)]
    pub fn rest(n: u64) { fill!(check(&n)); fill!(check(&n)); fill!(check(&n)); fill!(check(&n)); }
    /// Ordered map: a sorted ring, or a tree.
    pub enum Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
    impl<K, V> Map<K, V> {
        pub fn new() -> Self { Map::Ring(VecDeque::with_capacity(0)) }
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            Iter(match self { Map::Ring(ring) => rows::Rows::Ring(ring.iter()), Map::Tree(tree) => rows::Rows::Tree(tree.iter()) })
        }
        #[inline]
        pub fn values(&self) -> impl Iterator<Item = &V> { self.iter().map(|(_, v)| v) }
        pub fn into_iter(self) -> IntoIter<K, V> {
            match self { Map::Ring(ring) => IntoIter::Ring(ring.into_iter()), Map::Tree(tree) => IntoIter::Tree(tree.into_iter()) }
        }
    }
    /// Iterates a map in key order.
    pub struct Iter<'a, K, V>(pub rows::Rows<'a, K, V>);
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> { self.0.next() }
    }
    pub enum IntoIter<K, V> { Ring(vec_deque::IntoIter<(K, V)>), Tree(btree_map::IntoIter<K, V>) }
    impl<K, V> Iterator for IntoIter<K, V> {
        type Item = (K, V);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self { IntoIter::Ring(rows) => rows.next(), IntoIter::Tree(rows) => rows.next() }
        }
    }
}
use map::Map;
pub mod weight {
    use super::*;
    pub type Stakes = Map<Address, u64>;
    impl Stakes {
        #[inline]
        pub fn get(&self, key: &Address) -> Option<&u64> {
            match self {
                Map::Ring(ring) => ring.binary_search_by(|row| row.0.cmp(key)).ok().and_then(|i| ring.get(i)).map(|row| &row.1),
                Map::Tree(tree) => tree.get(key),
            }
        }
        /// Addresses of the rows that have stake.
        pub fn known<V>(&self, rows: &Map<Address, V>) -> BTreeSet<Address> {
            rows.iter().filter_map(|(key, _)| self.get(key).map(|_| *key)).collect()
        }
        #[track_caller]
        pub fn signed(&self, voters: &BTreeSet<Address>) -> u64 {
            sum(voters.iter().filter_map(|key| { let stake = self.get(key).copied(); let _ = &voters; stake }))
        }
        #[track_caller]
        pub fn total(&self) -> u64 { sum(self.iter().map(|(_, stake)| *stake)) }
    }
    #[track_caller]
    pub fn sum<I: Iterator<Item = u64>>(rows: I) -> u64 {
        // Stands for the size of the real body.
        fill!(check(&rows));
        let mut sum = 0u64;
        for n in rows { let (next, over) = sum.overflowing_add(n); sum = if over { check(std::panic::Location::caller()); u64::MAX } else { next }; }
        sum
    }
}

pub mod error {
    /// Error with 46 kinds; three of them own strings.
    #[repr(u8)]
    pub enum Error { None = 0, TwoTexts(String, String) = 0x10, First(String) = 0x13, Second(String) = 0x20, Last([u64; 8]) = 0x2d }
}
use error::Error;
pub mod select {
    use super::*;
    pub struct Selector(pub [u64; 18]);
    impl Selector {
        #[inline(never)]
        pub fn stakes(&self, round: u64) -> Result<&weight::Stakes, Error> { check(&(&self.0, round)); black_box(Err(Error::None)) }
        #[inline(never)]
        #[track_caller]
        pub fn quorum(&self, stakes: &weight::Stakes, voters: &BTreeSet<Address>, round: u64, strict: bool) -> bool {
            check(&(&self.0, stakes, voters, round, strict, std::panic::Location::caller()));
            black_box(true)
        }
        #[inline(never)]
        pub fn proposer(&self, round: u64, epoch: u64) -> Result<Address, Error> { check(&(&self.0, round, epoch)); black_box(Ok(Address([0; 20]))) }
    }
}
pub mod log {
    use super::*;
    pub enum Kind { NotVoted, Voted, Skipped }
    pub enum Reason { Qc, Tc { kind: Kind, voted: u64, current: Result<Address, Error>, next: Result<Address, Error> } }
    pub struct Advance { pub reason: Reason, pub from: u64, pub to: u64 }
    pub struct Log(pub [u64; 113]);
    impl Log {
        #[inline(never)]
        pub fn advance(&mut self, event: Advance) { check(&(&self.0, &event)); }
    }
    pub struct Counts(pub [u64; 9]);
    impl Counts {
        #[inline(never)]
        pub fn add(&mut self, code: u8, count: usize) { check(&(&self.0, count, code)); }
    }
}
use log::{Advance, Kind, Reason};

/// Certificate that a round timed out.
#[repr(C)]
pub struct Tc { votes: Map<Address, [u32; 19]>, rest: [u64; 9], signers: Result<Vec<[u64; 13]>, Box<dyn std::error::Error>>, tail: u64, round: u64 }
pub enum Sent { No, Yes }
#[repr(C)]
pub struct Timeout { signers: Map<Address, [u64; 9]>, word20: u64, word28: u64, round: u64, word38: u64, epoch: u64, rest: [u64; 19] }
#[repr(C)]
pub struct Timeouts { votes: Map<Address, Timeout>, tc: Option<Tc>, count: u64, sent: Sent, done: bool }
pub mod rows {
    use super::*;
    /// Stands for the other code of this module.
    #[inline(never)]
    pub fn rest(n: u64) { fill!(check(&n)); fill!(check(&n)); fill!(check(&n)); fill!(check(&n)); }
    /// Rows of a ring or of a tree.
    pub enum Rows<'a, K, V> { Ring(vec_deque::Iter<'a, (K, V)>), Tree(btree_map::Iter<'a, K, V>) }
    impl<'a, K, V> Iterator for Rows<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self { Rows::Ring(rows) => rows.next().map(|(k, v)| (k, v)), Rows::Tree(rows) => rows.next() }
        }
    }
}
#[repr(C)]
pub struct Timer { period: Duration, sleep: Pin<Box<Sleep>>, armed: bool }
impl Timer {
    fn restart(&mut self) {
        self.sleep.as_mut().reset(Instant::now().checked_add(self.period).unwrap());
        self.armed = true;
    }
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Mark { round: Option<u64>, rest: [u64; 4] }
#[repr(C)]
pub struct Marks { initial: Mark, cell: Arc<Mutex<Option<Mark>>> }
impl Tc {
    #[inline(never)]
    pub fn new(round: u64, votes: Vec<Timeout>) -> Option<Tc> { check(&(round, &votes)); black_box(None) }
}
pub mod time {
    use super::*;
    #[inline(never)]
    pub fn seconds(value: f64) -> Duration { check(&value); black_box(Duration::from_secs_f64(value)) }
}
use time::seconds;
/// Seconds as a signed time difference, up to the longest one.
fn delta(by: f64) -> TimeDelta { TimeDelta::nanoseconds(seconds(by).as_nanos().try_into().unwrap_or(i64::MAX)) }
impl Marks {
    fn raise(&self, round: u64) {
        let mut mark = self.cell.lock();
        let mark = mark.get_or_insert(self.initial);
        if let Some(seen) = mark.round { if seen > round { return; } }
        mark.round = Some(round);
    }
}
#[repr(C)]
pub struct State {
    head: [u64; 15], marks: Option<Marks>, p1: [u64; 101], log: log::Log, epoch: u64, p2: [u64; 4], selector: select::Selector,
    timeouts: Timeouts, p3: [u64; 54], timer: Timer, leader_timer: Timer, p4: [u64; 2], counts: Arc<Mutex<log::Counts>>,
    round: u64, voted: u64, p5: [u64; 20], earliest: NaiveDateTime, clock: NaiveDateTime, p6: [u32; 6], me: Address, paced: bool,
}
impl State {
    /// Stands for the callers.
    #[inline(never)]
    pub fn drive(&mut self) -> Result<u64, Error> { self.on_timeouts()?; check(&*self); self.on_timeouts()?; Ok(self.voted) }
    /// Acts on the timeouts of this round once enough stake has signed them.
    #[inline(never)]
    fn on_timeouts(&mut self) -> Result<(), Error> {
        let Some(best) = self.timeouts.votes.values().max_by_key(|vote| vote.round) else { return Ok(()); };
        let epoch = best.epoch;
        let stakes = self.selector.stakes(epoch)?;
        let voters = stakes.known(&self.timeouts.votes);
        let signed = stakes.signed(&voters);
        let total = stakes.total();
        let quorum = self.selector.quorum(stakes, &voters, self.round, false);
        if !matches!(self.timeouts.sent, Sent::Yes) && signed.saturating_mul(3) > total { self.send_timeout(); }
        if quorum {
            let votes = std::mem::replace(&mut self.timeouts.votes, Map::new());
            let votes = votes.into_iter().filter(|(key, _)| voters.contains(key)).map(|(_, vote)| vote).collect();
            if let Some(tc) = Tc::new(self.round, votes) { self.enter(tc); }
        }
        Ok(())
    }
    fn enter(&mut self, tc: Tc) { if self.advance(tc.round, Some(tc)) { self.propose(); } }
    #[inline(never)]
    fn send_timeout(&mut self) { check(&*self); self.timeouts.sent = Sent::Yes; }
    #[inline(never)]
    fn propose(&mut self) { check(&*self); self.voted += 1; }
    /// Moves past a certified or timed out round.
    #[inline(never)]
    fn advance(&mut self, round: u64, tc: Option<Tc>) -> bool {
        let current = self.round;
        if round < current { return false; }
        let next_round = round.saturating_add(1);
        self.round = next_round;
        let reason = if tc.is_some() {
            Reason::Tc {
                current: self.selector.proposer(current, self.epoch),
                next: self.selector.proposer(current.saturating_add(1), self.epoch),
                kind: if round == current { if self.voted == current { Kind::Voted } else { Kind::NotVoted } } else { Kind::Skipped },
                voted: self.voted,
            }
        } else { Reason::Qc };
        self.log.advance(Advance { reason, from: current, to: next_round });
        self.counts.lock().add(if round == current { if tc.is_none() { 6 } else { 7 } } else { 8 }, 1);
        if let Some(marks) = &self.marks { marks.raise(round); }
        if tc.is_none() && self.voted != round {
            self.earliest = self.clock.checked_add_signed(delta(if self.paced { 0.05 } else { 0.0 })).unwrap_or(NaiveDateTime::MAX);
        }
        self.timeouts = Timeouts { votes: Map::new(), tc, count: 0, sent: Sent::No, done: false };
        self.timer.restart();
        match self.selector.proposer(self.round, self.epoch) {
            Ok(leader) => if leader == self.me { self.leader_timer.restart(); },
            Err(_error) => (),
        }
        true
    }
}
/// Second user of the drops, so that they stay separate functions, as in #115.
#[inline(never)]
pub fn others(state: &mut State, tc: Tc, more: Box<Tc>, error: Error) { drop(tc); drop(more); drop(error); state.timeouts = Timeouts { votes: Map::new(), tc: None, count: 1, sent: Sent::Yes, done: false }; }
#[inline(never)]
pub fn run() {
    trees::all();
    let state: Option<Box<State>> = black_box(None);
    if let Some(mut state) = state { let tc = || black_box(None::<Tc>).unwrap();
        others(&mut state, tc(), Box::new(tc()), black_box(Error::First(String::new()))); black_box(state.advance(black_box(1), black_box(None))); black_box(state.drive().is_ok()); }
}

/// Other users of the standard trees, which keep them in codegen units of their own.
pub mod trees {
    use super::*;
    fn one<K: Ord + Copy, V>(mut tree: BTreeMap<K, V>, key: K, make: fn() -> V) {
        tree.insert(key, make());
        for row in &tree { black_box((row.0, row.1)); }
        for row in tree.iter_mut() { black_box((row.0, row.1)); }
        for row in tree.range(key..).rev() { black_box((row.0, row.1)); }
        black_box(tree.remove(&key));
        black_box(tree.first_entry().map(|row| row.remove()));
        tree.retain(|key, _| black_box(key) < key);
        for row in tree { black_box(row); }
    }
    #[inline(never)]
    pub fn all() {
        one::<Address, Timeout>(black_box(BTreeMap::new()), Address([1; 20]), || black_box(None).unwrap());
        one::<Address, u64>(black_box(BTreeMap::new()), Address([1; 20]), || 1);
        let mut set = black_box(BTreeSet::<Address>::new());
        set.insert(Address([2; 20]));
        for row in set { black_box(row); }
        one::<u64, [u64; 5]>(black_box(BTreeMap::new()), 1, || [1; 5]);
        one::<u32, String>(black_box(BTreeMap::new()), 1, String::new);
        one::<[u8; 32], Vec<u64>>(black_box(BTreeMap::new()), [1; 32], Vec::new);
    }
}
