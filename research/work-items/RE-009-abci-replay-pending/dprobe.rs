//! RE-009. Timer scan and ready queue at the replay finalizer. MIT.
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
#[repr(C)]
pub struct Row(u64, Collections, [u8; 32]);
#[repr(C)]
pub struct Collections([usize; 8]);
impl Drop for Collections {
    fn drop(&mut self) {
        release(self)
    }
}
// Opaque Rust boundaries for object comparison only. Neither is linked or run.
unsafe extern "Rust" {
    safe fn drop_maps(c: &mut Collections);
    safe fn keep(s: &mut Scan, k: &u64, t: &mut Time) -> bool;
}
#[inline(never)]
fn release(c: &mut Collections) {
    drop_maps(c)
}
#[inline(never)]
fn retain(p: &mut Pending, mut s: Scan) {
    match p {
        Pending::Small(q) => {
            q.retain_mut(|(k, t)| keep(&mut s, k, t));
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
    queue::take_ready(&mut t.ready, |r| r.1.0[3] != 0)
}
fn main() {
    std::hint::black_box(drain as *const ());
}

#[path = "../RE-009-node115-part-abci-04-proof/queue.rs"]
mod queue;
extern crate alloc;
