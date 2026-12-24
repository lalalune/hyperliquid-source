//! Clean-room model of the #115 consensus step that publishes execution state updates. MIT.
//! Only `Publisher::publish` is matched; every other body is a stand-in and names are inferred.
#![allow(dead_code)]
use parking_lot::Mutex;
use std::{alloc::{GlobalAlloc, Layout}, collections::BTreeSet, hint::black_box, net::Ipv4Addr, sync::Arc, time::Instant};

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
/// Repeats a call until a stand-in is too large to inline.
macro_rules! fill { ($e:expr) => {{ seven!($e); seven!($e); seven!($e); seven!($e); seven!($e); seven!($e) }}; }
macro_rules! seven { ($e:expr) => {{ $e; $e; $e; $e; $e; $e; $e }}; }

pub mod clock {
    use super::*;
    #[derive(Clone, Copy)]
    pub struct Time(pub [u32; 3]);
    #[inline(never)]
    pub fn now() -> Time { check(&()); Time(black_box([0; 3])) }
    /// Limits how often something is done.
    pub struct Ticker(pub [u64; 3]);
    impl Ticker {
        #[inline(never)]
        pub fn due(&mut self, now: &Time) -> bool { check(&(&self.0, now)); black_box(false) }
    }
}
pub mod metric {
    use super::*;
    pub struct Histogram(pub [u64; 76]);
    impl Histogram {
        #[track_caller]
        pub fn observe_one(&self, value: f64) { self.observe(value, 1) }
        #[track_caller]
        #[inline(never)]
        pub fn observe(&self, value: f64, count: usize) { check(&(&self.0, value, count, std::panic::Location::caller())); }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
pub enum Label { Fixed(&'static str), Numbered(u64, u64) }

/// Lock whose waits are measured.
#[repr(C)]
pub struct Timed<T> { data: Mutex<T>, stats: [u64; 12] }
#[track_caller]
fn scope<R, F: FnOnce() -> R>(stats: &[u64; 12], body: F, kind: Option<&u64>) -> R {
    fill!(check(&(stats, kind, std::panic::Location::caller())));
    body()
}
pub mod ips {
    use super::*;
    /// State of the firewall's addresses.
    pub struct Firewall { pub words: [u64; 34], pub list: Vec<u64> }
    pub struct Peers([u64; 19]);
    pub struct Computed { pub rows: Result<Vec<[u64; 3]>, Box<dyn std::error::Error>>, pub word: u64, pub first: BTreeSet<Address>, pub second: BTreeSet<Address>, pub rest: [u64; 3] }
    #[inline(never)]
    pub fn peers(mode: u8, table: &[u64; 100], me: &Option<Address>) -> Peers { check(&(mode, table, me)); Peers(black_box([0; 19])) }
    #[inline(never)]
    pub fn compute(peers: Peers, mode: u8, firewall: &Mutex<Firewall>, due: bool) -> Computed {
        check(&(&peers.0, mode, firewall, due));
        Computed { rows: black_box(Ok(Vec::new())), word: black_box(0), first: BTreeSet::new(), second: BTreeSet::new(), rest: black_box([0; 3]) }
    }
}
use ips::*;
impl Timed<Firewall> {
    #[track_caller]
    #[inline(always)]
    fn maybe_update(&self, kind: Option<&u64>) {
        let label = Label::Fixed("firewall_ips_maybe_update");
        scope(&self.stats, || { let mut data = self.data.lock(); fill!(check(&(&mut data.list, &label))) }, kind)
    }
    #[track_caller]
    #[inline(always)]
    fn differs(&self, computed: &Computed, kind: Option<&u64>) -> bool {
        let label = Label::Fixed("check_computed_ips");
        scope(&self.stats, || { let data = self.data.lock(); fill!(check(&(&data.words, &*computed, &label))); black_box(true) }, kind)
    }
    #[track_caller]
    #[inline(always)]
    fn replace(&self, computed: Computed, kind: Option<&u64>) {
        let label = Label::Fixed("update_computed_ips");
        scope(&self.stats, || { let mut data = self.data.lock(); fill!(check(&(&mut data.words, &label))); drop(computed) }, kind)
    }
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Rows(Vec<u64>, BTreeSet<Address>, u64);
/// What the execution state sends on.
#[repr(C)]
pub struct Update { first: Vec<(u64, BTreeSet<Address>)>, second: Vec<(u64, Rows)>, rest: [u64; 13], third: BTreeSet<Address> }
/// Row of 80 bytes with a packed address at 0x45.
#[repr(C)]
pub struct Row { words: [u64; 8], pad: [u8; 5], place: (Ipv4Addr, u8), tail: [u8; 6] }
pub struct Placed { rows: Option<Vec<Row>>, word: u64 }
pub struct Projection { rows: Vec<(Ipv4Addr, u8)>, word: u64 }
#[repr(C)]
pub struct State { head: [u8; 0xb9a], mode: u8, pad: [u8; 0x1ed], table: [u64; 100], gap: [u8; 0x2838], placed: Placed }

/// State with a counter that changes behind a shared reference.
#[repr(C)]
pub struct Shared { state: Box<State>, reads: std::cell::Cell<u64> }
impl std::ops::Deref for Shared { type Target = State; #[inline(always)] fn deref(&self) -> &State { &self.state } }

/// Reads the state since the given positions.
fn updates(state: &Shared, since: Option<(u64, u64)>, me: &Option<Address>) -> Update {
    fill!(check(&(state, since, me)));
    Update { first: Vec::new(), second: Vec::new(), rest: black_box([0; 13]), third: BTreeSet::new() }
}
pub struct Watch<T> { value: Mutex<Option<T>> }
impl<T> Watch<T> {
    #[track_caller]
    fn send(&self, value: T) { fill!(check(&(&self.value, &value, std::panic::Location::caller()))); *self.value.lock() = Some(value); }
}
pub struct Sender<T> { queue: Arc<Mutex<Vec<T>>>, rest: [u64; 4] }
impl<T> Sender<T> {
    #[track_caller]
    fn send(&self, value: T) { fill!(check(&(&self.rest, &value, std::panic::Location::caller()))); self.queue.lock().push(value); }
}
pub enum Role { Validator(Address), Other }
#[repr(C)]
pub struct Publisher {
    time: metric::Histogram,
    role: Role,
    ticker: clock::Ticker,
    computed: Arc<Timed<Firewall>>,
    firewall: Arc<Timed<Firewall>>,
    sender: Sender<Update>,
    placed: Arc<Watch<Projection>>,
    first: u64,
    second: u64,
}
fn refresh(due: bool, firewall: &Arc<Timed<Firewall>>, state: &Shared, me: Address) -> Computed {
    if due { firewall.maybe_update(None); }
    let mode = state.mode;
    let peers = peers(mode, &state.table, &Some(me));
    compute(peers, mode, &firewall.data, due)
}
/// Reads the state since the given positions, for one viewer.
#[inline]
fn since(state: &Shared, positions: (u64, u64), me: Option<Address>) -> Update { updates(state, Some(positions), &me) }
impl Publisher {
    #[inline(never)]
    pub fn publish(&mut self, state: &Shared) {
        let start = Instant::now();
        let ticker = &mut self.ticker;
        let me = match self.role {
            Role::Validator(me) => {
                let due = ticker.due(&clock::now());
                let computed = refresh(due, &self.firewall, state, me);
                let current = &*self.computed;
                if current.differs(&computed, None) { current.replace(computed, None); }
                Some(me)
            }
            Role::Other => None,
        };
        let update = since(state, (self.first, self.second), me);
        if let Some(last) = update.first.iter().max() { self.first = last.0; }
        if let Some(last) = update.second.iter().max() { self.second = last.0; }
        let placed = &state.placed;
        let rows = match &placed.rows { Some(rows) => rows.iter().map(|row| row.place).collect(), None => Vec::new() };
        let projection = Projection { rows, word: placed.word };
        self.placed.send(projection);
        self.sender.send(update);
        let elapsed = start.elapsed().as_secs_f64();
        self.time.observe_one(if elapsed.is_finite() { elapsed } else { 0.0 });
    }
}
fn timed() -> Arc<Timed<Firewall>> { Arc::new(Timed { data: Mutex::new(Firewall { words: black_box([0; 34]), list: Vec::new() }), stats: black_box([0; 12]) }) }
/// Second caller of the stand-ins, so that they stay separate functions, as in #115.
#[inline(never)]
fn others(publisher: &Publisher, state: &Shared) {
    let kind = black_box(7);
    scope(&publisher.computed.stats, || (), Some(&kind));
    publisher.firewall.maybe_update(Some(&kind));
    let computed = compute(peers(1, &state.table, &None), 1, &publisher.firewall.data, false);
    if publisher.computed.differs(&computed, Some(&kind)) { publisher.computed.replace(computed, Some(&kind)); }
    publisher.placed.send(Projection { rows: Vec::new(), word: 1 });
    publisher.sender.send(updates(state, None, &None));
}
#[inline(never)]
pub fn run() {
    let mut publisher = Publisher {
        time: metric::Histogram(black_box([0; 76])), role: black_box(Role::Other), ticker: clock::Ticker(black_box([0; 3])),
        computed: timed(), firewall: timed(), sender: Sender { queue: Arc::default(), rest: black_box([0; 4]) },
        placed: Arc::new(Watch { value: Mutex::new(None) }), first: 0, second: 0,
    };
    let state = black_box(Shared { state: Box::new(State { head: [0; 0xb9a], mode: 0, pad: [0; 0x1ed], table: [0; 100], gap: [0; 0x2838], placed: Placed { rows: None, word: 0 } }), reads: std::cell::Cell::new(0) });
    others(&publisher, &state);
    publisher.publish(&state);
}
