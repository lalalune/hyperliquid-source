//! RE-002 (11389), MIT: msgpack Serialize of the order-book PriorityDequeEntry {t: Time, k: PriorityKey} in a level deque.
use serde::Serialize;
use std::collections::VecDeque;
use tikv_jemallocator::Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PriorityRate(pub u32);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PriorityKey { pub r: PriorityRate, pub o: Oid }
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Oid(pub u64);
#[derive(Serialize)]
pub struct PriorityDequeEntry { pub t: chrono::NaiveDateTime, pub k: PriorityKey }
#[derive(Serialize)]
pub struct Level { pub p: std::collections::BTreeMap<PriorityKey, u64>, pub q: VecDeque<PriorityDequeEntry>, pub z: Option<u64> }
#[inline(never)]
fn write_level(l: &Level) -> Vec<u8> { rmp_serde::to_vec_named(l).unwrap() }
fn main() {
    let n = std::env::args().count() as u64;
    let t = chrono::DateTime::from_timestamp(n as i64, 0).unwrap().naive_utc();
    let mut q = VecDeque::new();
    q.push_back(PriorityDequeEntry { t, k: PriorityKey { r: PriorityRate(n as u32), o: Oid(n) } });
    let l = std::hint::black_box(Level { p: [(PriorityKey { r: PriorityRate(1), o: Oid(n) }, n)].into_iter().collect(), q, z: Some(n) });
    std::hint::black_box(write_level(&l));
}
