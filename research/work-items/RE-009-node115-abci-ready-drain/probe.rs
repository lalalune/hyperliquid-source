//! RE-009 #3923. Live tracker queue. MIT.
//! Scan adapted from RE-009-abci-replay-pending/dprobe.rs and row from
//! RE-009-node115-abci-round-map-cleanup/pair.rs (same repository).
include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroI32;
#[repr(C)]
pub struct Time(NonZeroI32, u32, u32);
pub enum Pending {
    Small(VecDeque<(u64, Time)>),
    Large(BTreeMap<u64, Time>),
}
#[repr(C)]
pub struct Scan<'a> {
    now: &'a Time,
    history: &'a mut [usize; 9],
    ready: &'a mut Vec<Row>,
    delay: &'a f64,
    registry: &'a usize,
    count: &'a mut usize,
    budget: &'a usize,
}
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box as b, ptr::drop_in_place as drop};
type Block = [u64; 9];
pub struct Other(Block);
type K = [u8; 20];
type A = L1Map<K, Other>;
type B = L1Map<K, Block>;
#[repr(C)]
pub struct Row(u64, A, B, [u64; 4]);

// The timer predicate remains an external Rust boundary. Object comparison only.
unsafe extern "Rust" {
    safe fn keep(s: &mut Scan, k: &u64, t: &mut Time) -> bool;
}
#[inline(never)]
fn retain(p: &mut Pending, mut s: Scan) {
    match p {
        Pending::Small(q) => {
            q.retain_mut(|row| ring(&mut s, row));
            shrink(p)
        }
        Pending::Large(m) => {
            m.retain(move |k, t| keep(&mut s, k, t));
            shrink(p)
        }
    }
}
#[inline]
fn shrink(p: &mut Pending) {
    if let Pending::Large(m) = p
        && m.len() < 32
    {
        *p = Pending::Small(std::mem::take(m).into_iter().collect());
    }
}
#[repr(C)]
pub struct Tracker {
    history: [usize; 9],
    ready: Vec<Row>,
    pending: Pending,
    maximum: u64,
    delay: f64,
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn drain(t: &mut Tracker, now: &Time, registry: &usize) -> Vec<Row> {
    let budget = match &t.pending {
        Pending::Large(m) => m.len(),
        Pending::Small(q) => q.len(),
    }
    .saturating_sub(1000);
    let mut count = 0;
    retain(
        &mut t.pending,
        Scan {
            now,
            history: &mut t.history,
            ready: &mut t.ready,
            delay: &t.delay,
            registry,
            count: &mut count,
            budget: &budget,
        },
    );

    let mut rows = std::mem::take(&mut t.ready);
    rows.retain(|r| !r.1.is_empty());
    rows
}
fn main() {
    b(drain as *const ());
    b(drop::<Row> as unsafe fn(_));
    b(IntoIter::<K, Block>::next as fn(&mut _) -> _);
    b(IntoIter::<[u8; 32], Block>::next as fn(&mut _) -> _);
}
const _: () = {
    assert!(std::mem::offset_of!(Tracker, ready) == 0x48);
    assert!(std::mem::offset_of!(Tracker, pending) == 0x60);
    assert!(std::mem::offset_of!(Tracker, delay) == 0x88);
    assert!(size_of::<Scan>() == 56);
    assert!(size_of::<Time>() == 12);
    assert!(size_of::<Row>() == 104);
    assert!(std::mem::offset_of!(Row, 1) == 8);
    assert!(std::mem::offset_of!(Row, 2) == 40);
    assert!(size_of::<(K, Block)>() == 96);
};

#[inline(never)]
fn ring(s: &mut Scan, row: &mut (u64, Time)) -> bool {
    keep(s, &row.0, &mut row.1)
}
