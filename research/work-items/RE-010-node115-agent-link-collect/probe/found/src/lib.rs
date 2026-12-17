//! Foundation-side boundary: time conversion and the allocator entry points.
use chrono::{NaiveDateTime, TimeDelta};
use std::time::Duration;

/// Same role as node #115 0x15ed960 (already registered); only the call boundary matters here.
#[inline(never)]
pub fn seconds(x: f64) -> Duration {
    Duration::from_secs_f64(x)
}

pub fn deadline(start: &NaiveDateTime, secs: f64) -> NaiveDateTime {
    start
        .checked_add_signed(TimeDelta::nanoseconds(seconds(secs).as_nanos().min(i64::MAX as u128) as i64))
        .unwrap_or(NaiveDateTime::MAX)
}

// Allocator boundary stand-ins backed by the system allocator.
unsafe extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn aligned_alloc(a: usize, n: usize) -> *mut u8;
    fn free(p: *mut u8);
}
#[inline(never)]
pub unsafe extern "C" fn je_malloc(n: usize) -> *mut u8 {
    unsafe { malloc(n) }
}
#[inline(never)]
pub unsafe extern "C" fn je_mallocx(n: usize, flags: i32) -> *mut u8 {
    let a = (1usize << flags).max(16);
    unsafe { aligned_alloc(a, n.next_multiple_of(a)) }
}
#[inline(never)]
pub unsafe extern "C" fn je_sdallocx(p: *mut u8, n: usize, flags: i32) {
    std::hint::black_box((n, flags));
    unsafe { free(p) }
}

/// Stand-in for the base-crate LazyLock initializer (0x1568de0); only the call boundary matters.
#[inline(never)]
pub fn lu_init() -> [u64; 3] {
    std::hint::black_box([1, 2, 3])
}

pub static LU: std::sync::LazyLock<[u64; 3]> = std::sync::LazyLock::new(lu_init);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl Address {
    pub const fn zero() -> Self {
        Address([0; 20])
    }
}
pub struct Agent { pub name: String, pub until: Option<NaiveDateTime>, pub address: Address }

/// Upstream user of Vec<Agent>::push: instantiates RawVec<Agent>::grow_one in this crate.
#[inline(never)]
pub fn push_agent(v: &mut Vec<Agent>, a: Agent) {
    v.push(a)
}

/// Upstream user of Vec<Address>::push: instantiates RawVec<Address>::grow_one in this crate.
#[inline(never)]
pub fn push_address(v: &mut Vec<Address>, a: Address) {
    v.push(a)
}

/// Out-of-line IndexSet<Address>::get_index_of (node #115 0x4716520 role); only the call boundary matters.
#[inline(never)]
pub fn index_of(set: &indexmap::IndexSet<Address>, a: &Address) -> Option<usize> {
    set.get_index_of(a)
}
