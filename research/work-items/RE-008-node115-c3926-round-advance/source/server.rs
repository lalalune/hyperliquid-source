//! Clean-room model of the #115 HotStuff round advance. MIT.
//! Only `State::advance` is matched; every other body is a stand-in and names are inferred.
#![allow(dead_code)]
use chrono::{NaiveDateTime, TimeDelta};
use parking_lot::Mutex;
use std::{alloc::{GlobalAlloc, Layout}, collections::{BTreeMap, VecDeque}, hint::black_box, pin::Pin, sync::Arc, time::Duration};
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
/// Ordered map: a sorted ring, or a tree.
pub enum Map<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
impl<K, V> Map<K, V> {
    pub fn new() -> Self { Map::Ring(VecDeque::with_capacity(0)) }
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
pub struct Tc { votes: Map<Address, [u32; 19]>, rest: [u64; 9], signers: Result<Vec<[u64; 13]>, Box<dyn std::error::Error>>, tail: [u64; 2] }
#[repr(C)]
pub struct Timeouts { votes: Map<Address, (Vec<u64>, [u32; 51])>, tc: Option<Tc>, count: u64, sent: bool, done: bool }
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
    /// Moves past a certified or timed out round.
    #[inline(never)]
    pub fn advance(&mut self, round: u64, tc: Option<Tc>) -> bool {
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
        self.timeouts = Timeouts { votes: Map::new(), tc, count: 0, sent: false, done: false };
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
pub fn others(state: &mut State, tc: Tc, more: Box<Tc>, error: Error) { drop(tc); drop(more); drop(error); state.timeouts = Timeouts { votes: Map::new(), tc: None, count: 1, sent: true, done: false }; }
#[inline(never)]
pub fn run() {
    let state: Option<Box<State>> = black_box(None);
    if let Some(mut state) = state { let tc = || black_box(None::<Tc>).unwrap();
        others(&mut state, tc(), Box::new(tc()), black_box(Error::First(String::new()))); black_box(state.advance(black_box(1), black_box(None))); }
}
