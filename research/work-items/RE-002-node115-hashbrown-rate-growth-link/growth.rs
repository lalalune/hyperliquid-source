use std::collections::{HashMap, HashSet};
use std::hint::black_box;
use std::net::IpAddr;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Default)]
struct Usage {
    amount: u64,
    requests: u64,
}

fn main() {
    let key = black_box(IpAddr::from([127, 0, 0, 1]));
    let mut usage = black_box(HashMap::<IpAddr, Usage>::new());
    let row = usage.entry(key).or_default();
    row.amount += 10;
    row.requests += 1;
    let mut rejected = black_box(HashSet::<IpAddr>::new());
    rejected.insert(key);
    let mut limits = black_box(HashMap::<IpAddr, u64>::new());
    limits.insert(key, black_box(1));
    let extra = black_box(23);
    let _ = black_box(usage.try_reserve(extra));
    let _ = black_box(rejected.try_reserve(extra));
    let _ = black_box(limits.try_reserve(extra));
    black_box((usage, rejected, limits));
}
