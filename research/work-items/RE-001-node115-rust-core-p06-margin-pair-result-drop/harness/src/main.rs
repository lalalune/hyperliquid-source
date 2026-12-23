use mt::{MarginTable, MarginTier};
use std::collections::BTreeMap;
use std::hint::black_box;

#[cfg(target_os = "linux")]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn parse(s: &str) -> Result<MarginTable, serde_json::Error> {
    serde_json::from_str(s)
}

#[inline(never)]
fn tiers(m: BTreeMap<u64, MarginTier>) -> Vec<(u64, MarginTier)> {
    m.into_iter().collect()
}

pub struct MarginTableId(pub std::num::NonZeroU32);
type Pair = (MarginTableId, MarginTable);

#[inline(never)]
fn parse_pair(s: &str) -> Result<Pair, serde_json::Error> {
    let r: Result<(u32, MarginTable), _> = serde_json::from_str(s);
    r.map(|(k, t)| (MarginTableId(std::num::NonZeroU32::new(k.max(1)).unwrap()), t))
}

#[inline(never)]
fn io1(e: Option<std::io::Error>) -> bool {
    e.is_some()
}

#[inline(never)]
fn io2(e: Vec<std::io::Error>) -> usize {
    e.len()
}

fn main() {
    let s = std::env::args().nth(1).unwrap_or_default();
    unsafe {
        let r = parse_pair(&s);
        let mut r = std::mem::ManuallyDrop::new(r);
        let f2: unsafe fn(*mut Result<Pair, serde_json::Error>) = std::ptr::drop_in_place;
        black_box(f2)(&mut *r);
    }
    black_box(io1(black_box(None)));
    black_box(io2(black_box(Vec::new())));
    black_box(tiers(black_box(BTreeMap::new())));
}
