//! Stand-ins for the parts of other crates that the publisher calls. Only layouts and arguments are used. MIT.
use bl::Address;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::panic::Location;
/// Uses a value and may panic, as the real callees may.
#[inline(never)]
pub fn check<T>(value: &T) { black_box(value); assert!(black_box(true)); }
#[derive(Clone, Copy)]
pub struct Time(pub [u32; 3]);
#[inline(never)]
pub fn now() -> Time { check(&()); Time(black_box([0; 3])) }
pub struct Ticker(pub [u64; 3]);
impl Ticker {
    #[inline(never)]
    pub fn due(&mut self, now: &Time) -> bool { check(&(&self.0, now)); black_box(false) }
}
pub struct Histogram(pub [u64; 76]);
impl Histogram {
    #[track_caller]
    pub fn observe_one(&self, value: f64) { self.observe(value, 1) }
    #[track_caller]
    #[inline(never)]
    pub fn observe(&self, value: f64, count: usize) { check(&(&self.0, value, count, Location::caller())); }
}
pub enum Label { Fixed(&'static str), Numbered(u64, u64) }
pub struct Firewall { pub words: [u64; 34], pub list: Vec<u64> }
/// Eight bytes of lock state before the value.
#[repr(C)]
pub struct Lock<T> { state: std::cell::Cell<u64>, pub value: std::cell::UnsafeCell<T> }
pub struct Peers(pub [u64; 19]);
pub struct Computed { pub rows: Result<Vec<[u64; 3]>, Box<dyn std::error::Error>>, pub word: u64, pub first: BTreeSet<Address>, pub second: BTreeSet<Address>, pub rest: [u64; 3] }
#[inline(never)]
pub fn peers(mode: bl::Chain, table: &node::Signers, me: &Option<Address>) -> Peers { check(&(mode, table as *const _, me)); Peers(black_box([0; 19])) }
#[inline(never)]
pub fn compute(peers: Peers, mode: bl::Chain, firewall: &Lock<Firewall>, due: bool) -> Computed {
    check(&(&peers.0, mode, firewall as *const _, due));
    Computed { rows: black_box(Ok(Vec::new())), word: black_box(0), first: BTreeSet::new(), second: BTreeSet::new(), rest: black_box([0; 3]) }
}
