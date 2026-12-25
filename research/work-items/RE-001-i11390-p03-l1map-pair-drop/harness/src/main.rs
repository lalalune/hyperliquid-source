// MIT. Clean-room harness, issue 11390 (rust-core-p03): drop glue of a record holding two L1Maps,
// #115 0x24ae690 0x277b250 0x57dbb30 0x5b165d0 (276 bytes each).
// Layout facts from #115: 0x20 bytes without drop, then L1Map with 32-byte Copy rows at +0x20, then L1Map with
// 20-byte Copy rows at +0x40. The types below are layout-equivalent stand-ins; the node's field names are not known.
// keep_set is an extra user of the second map's drop, which #115 calls out of line (build device).
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub type Address = [u8; 20];

#[repr(C)]
pub struct Rec { pub a: [u64; 4], pub m1: L1Map<Address, u64>, pub m2: L1Map<Address, ()> }

#[inline(never)]
fn mk(k: usize) -> Rec {
    let m1 = if k > 2 { L1Map::Large(BTreeMap::from([([k as u8; 20], 1)])) } else { L1Map::Small(VecDeque::from(vec![([1; 20], 2)])) };
    let m2 = if k > 3 { L1Map::Large(BTreeMap::from([([k as u8; 20], ())])) } else { L1Map::Small(VecDeque::from(vec![([2; 20], ())])) };
    Rec { a: [k as u64; 4], m1, m2 }
}
#[inline(never)]
fn keep_set(s: L1Map<Address, ()>) -> usize { match &s { L1Map::Small(d) => d.len(), L1Map::Large(m) => m.len() } }

// Build device (shared finding): a never-inlined into_iter().collect() of the first map's B-tree, so its drop is
// inlined into the record's drop as in #115.
#[inline(never)]
fn rows1(m: BTreeMap<Address, u64>) -> Vec<(Address, u64)> { m.into_iter().collect() }

fn main() {
    let k = black_box(std::env::args().count());
    let r = mk(k);
    println!("{}", r.a[0]);
    drop(black_box(r));
    let r2 = black_box(mk(k + 3));
    println!("{}", keep_set(r2.m2));
    let s = L1Map::Large(BTreeMap::from([([k as u8; 20], ())]));
    println!("{}", keep_set(black_box(s)));
    println!("{}", rows1(black_box(BTreeMap::from([([k as u8; 20], 9)]))).len());
}
