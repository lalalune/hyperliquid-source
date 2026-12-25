use serde::Deserialize;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[cfg(target_os = "linux")]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Deserialize)]
pub struct Time {
    pub date: i32,
    pub secs: u32,
    pub frac: u32,
}

#[derive(Deserialize)]
pub struct OraclePx {
    pub u: Time,
    pub p: u64,
    pub q: u64,
}

#[derive(Deserialize)]
pub struct OracleKindMap<T>(pub [T; 3]);

#[derive(Deserialize)]
pub struct OracleSnapshot {
    pub pxs2: Vec<OracleKindMap<OraclePx>>,
}

type Q = VecDeque<(Time, OracleSnapshot)>;

#[inline(never)]
fn parse_q(s: &str) -> Result<Q, serde_json::Error> {
    serde_json::from_str(s)
}

#[inline(never)]
fn io1(e: Option<std::io::Error>) -> bool {
    e.is_some()
}

#[inline(never)]
fn io2(e: Vec<std::io::Error>) -> usize {
    e.len()
}

#[inline(never)]
fn keys(m: BTreeMap<u64, u64>) -> Vec<(u64, u64)> {
    m.into_iter().collect()
}

fn main() {
    let s = std::env::args().nth(1).unwrap_or_default();
    unsafe {
        let r: Result<Q, serde_json::Error> = if s.is_empty() { Ok(VecDeque::new()) } else { Err(serde::de::Error::custom(s)) };
        let mut r = std::mem::ManuallyDrop::new(r);
        let f: unsafe fn(*mut Result<Q, serde_json::Error>) = std::ptr::drop_in_place;
        black_box(f)(&mut *r);
    }
    black_box(io1(black_box(None)));
    black_box(io2(black_box(Vec::new())));
    black_box(keys(black_box(BTreeMap::new())));
}
