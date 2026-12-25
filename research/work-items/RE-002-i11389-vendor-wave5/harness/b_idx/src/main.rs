#![forbid(unsafe_code)]
use indexmap::IndexMap;
use l_idx::{V232, V64, VA162, VS2};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)] fn f1a(m: &mut IndexMap<[u8; 20], V64>, k: [u8; 20]) -> &mut V64 { m.entry(k).or_default() }
#[inline(never)] fn f1b(m: &mut IndexMap<[u8; 20], V64>, k: [u8; 20]) -> u64 { m.entry(k).or_default().0[0] }
#[inline(never)] fn f1c(m: &mut IndexMap<[u8; 20], V64>, k: [u8; 20]) -> u64 { m.entry(k).or_default().0[1] }

#[inline(never)] fn f3a(m: &mut IndexMap<[u8; 20], V232>, k: [u8; 20]) -> &mut V232 { m.entry(k).or_default() }
#[inline(never)] fn f3b(m: &mut IndexMap<[u8; 20], V232>, k: [u8; 20]) -> u64 { m.entry(k).or_default().p1.b }
#[inline(never)] fn f3c(m: &mut IndexMap<[u8; 20], V232>, k: [u8; 20]) -> u64 { m.entry(k).or_default().p2.b }

#[inline(never)] fn f4a(m: &mut IndexMap<[u8; 20], VS2>, k: [u8; 20]) -> &mut VS2 { m.entry(k).or_default() }
#[inline(never)] fn f4b(m: &mut IndexMap<[u8; 20], VS2>, k: [u8; 20]) -> u64 { m.entry(k).or_default().extra.0 }
#[inline(never)] fn f4c(m: &mut IndexMap<[u8; 20], VS2>, k: [u8; 20]) -> u64 { m.entry(k).or_default().extra.1 }

#[inline(never)] fn f5a(m: &mut IndexMap<[u8; 20], VA162>, k: [u8; 20]) -> &mut VA162 { m.entry(k).or_default() }
#[inline(never)] fn f5b(m: &mut IndexMap<[u8; 20], VA162>, k: [u8; 20]) -> u8 { m.entry(k).or_default().a as u8 }
#[inline(never)] fn f5c(m: &mut IndexMap<[u8; 20], VA162>, k: [u8; 20]) -> bool { m.entry(k).or_default().opt.is_some() }

fn main() {
    let mut m1 = IndexMap::new();
    let mut m3 = IndexMap::new();
    let mut m4 = IndexMap::new();
    let mut m5 = IndexMap::new();
    let k = black_box([1u8; 20]);
    l_idx::grow_all(&mut m1, &mut m3, &mut m4, &mut m5, k);
    black_box(f1a(&mut m1, k)); black_box(f1b(&mut m1, k)); black_box(f1c(&mut m1, k));
    black_box(f3a(&mut m3, k)); black_box(f3b(&mut m3, k)); black_box(f3c(&mut m3, k));
    black_box(f4a(&mut m4, k)); black_box(f4b(&mut m4, k)); black_box(f4c(&mut m4, k));
    black_box(f5a(&mut m5, k)); black_box(f5b(&mut m5, k)); black_box(f5c(&mut m5, k));
}
