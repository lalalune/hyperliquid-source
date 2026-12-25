//! RE-010 #3917. Typed withdrawal rows. Allocator interface from RE-002-node115-alloc-ring-row-units.
//! The nested maps follow RE-010-i3917-bridge-linked-decisions. Compile to objects only.
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct B<const N: usize>([u8; N]);
type Digest = B<32>;
type Address = B<20>;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NoVoter {}
pub struct Votes<A, B, V> {
    first: L1Map<A, V>,
    second: L1Map<B, V>,
}
pub enum Status<D> {
    Done(D),
    Open,
}
pub struct Record<D, A, B, V> {
    status: Status<D>,
    votes: L1Map<D, Votes<A, B, V>>,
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
#[cfg(outer)]
type K = WithdrawKey;
#[cfg(outer)]
type V = Record<Payload, Digest, NoVoter, ()>;
#[cfg(any(inner, cleanup))]
type K = Payload;
#[cfg(any(inner, cleanup))]
type V = Votes<Digest, NoVoter, ()>;
#[cfg(voter)]
type K = Digest;
#[cfg(voter)]
type V = ();

#[inline(never)]
pub fn record(m: &mut L1Map<K, V>, k: K, v: V) {
    if let Entry::Vacant(e) = m.entry(k) {
        e.insert(v);
    }
}
type Row = (K, V);
#[inline(never)]
pub fn drain(v: VecDeque<Row>) -> Vec<Row> {
    v.into_iter().collect()
}
const _: () = assert!(
    size_of::<Row>()
        == if cfg!(outer) {
            104
        } else if cfg!(any(inner, cleanup)) {
            96
        } else {
            32
        }
);
#[cfg(any(voter, cleanup))]
#[inline(never)]
pub fn promote(v: VecDeque<Row>) -> std::collections::BTreeMap<K, V> {
    v.into_iter().collect()
}
#[cfg(voter)]
#[inline(never)]
pub fn demote(v: std::collections::BTreeMap<K, V>) -> VecDeque<Row> {
    v.into_iter().collect()
}
fn main() {
    #[cfg(not(cleanup))]
    std::hint::black_box(record as *const ());
    #[cfg(any(voter, cleanup))]
    std::hint::black_box(promote as *const ());
    #[cfg(voter)]
    std::hint::black_box(demote as *const ());
    #[cfg(not(any(voter, cleanup)))]
    std::hint::black_box(drain as *const ());
}
