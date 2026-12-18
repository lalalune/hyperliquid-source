// MIT. The tracker state, LazyLock and watermark probe are adapted from
// RE-009-node115-storage-abci-logic-byte-matches/verify.py (MAIN_RS).
// The two watermark helpers, Location identities and initialization are
// probe boundaries. Only the caller and selected callees are compared.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
type Sig = [u64; 9];
struct Vote(Map<[u8; 32], Sig>, Map<[u8; 20], Sig>, [u8; 32]);
type Output = Vec<(u64, Vote)>;
const _: () = assert!(size_of::<Vote>() == 96);
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
use std::sync::LazyLock;

static LOC1: u8 = 1;
static LOC2: u8 = 2;

static TRACKER_LOG_DIR: LazyLock<String> = LazyLock::new(|| {
    if black_box(false) {
        panic!("dir");
    }
    String::from("x")
});

pub struct TrackerState {
    pub pad0: [u8; 0x60],
    pub map: [u8; 0x20],
    pub max_height: u64,
    pub pad1: u64,
    pub sealed: u16,
}

pub struct Ctx12 {
    pub pad0: [u8; 0x10],
    pub seal_height: u64,
    pub pad1: [u8; 0x48],
    pub extra: u64,
}

#[inline(never)]
pub fn tracker_helper_1(m: &mut [u8; 0x20], h: u64, e: &u64, s: &'static u8) -> Vec<u64> {
    black_box((m, h, e, s));
    black_box(Vec::new())
}

#[inline(never)]
pub fn tracker_helper_2(
    v: &Vec<u64>,
    t: &mut TrackerState,
    cutoff: u64,
    x: &Context,
    opt: Option<u64>,
    s: &'static u8,
) {
    black_box((v, t, cutoff, x, opt, s));
}

#[inline(never)]
pub fn tracker_watermark_seal_prune(t: &mut TrackerState, h: u64, x: &Context, ctx: &Ctx12) {
    t.max_height = t.max_height.max(h);
    let _ = &*TRACKER_LOG_DIR;
    let v = tracker_helper_1(&mut t.map, h, &ctx.extra, &LOC1);
    if h == ctx.seal_height {
        t.sealed = 1;
    }
    let cutoff = h.saturating_sub(50_000);
    tracker_helper_2(&v, t, cutoff, x, None, &LOC2);
}

pub struct History([u64; 12]);
pub struct Context([u64; 3]);
// The selector is deliberately unresolved. Only its Rust call interface is modeled.
unsafe extern "Rust" {
    fn next_batch(t: &mut TrackerState, history: &History) -> Output;
}
#[inline(never)]
fn selected(t: &mut TrackerState, history: &History) -> Output {
    unsafe { next_batch(t, history) }
}
#[inline(never)]
pub fn process(t: &mut TrackerState, e: &Ctx12, h: &History, c: &Context) {
    for (height, _vote) in selected(t, h) {
        tracker_watermark_seal_prune(t, height, c, e)
    }
}
fn main() {
    black_box(tracker_helper_1 as *const ());
    black_box(tracker_helper_2 as *const ());
    black_box(process as *const ());
    black_box(std::ptr::drop_in_place::<Vote> as *const ());
    black_box(std::ptr::drop_in_place::<std::vec::IntoIter<(u64, Vote)>> as *const ());
    black_box(std::collections::btree_map::IntoIter::<[u8; 20], Sig>::next as *const ());
    black_box(std::collections::btree_map::IntoIter::<[u8; 32], Sig>::next as *const ());
}
