// MIT. Clean-room harness, issue 11390 (rust-core-p03): drop glue of records that each hold two L1Maps of Copy rows.
// #115 windows: R2 0x2301c00 0x594bc90 (362 B), R3 0x23119a0 0x5957790 (362 B). R1 (0x23038a0 0x594d070, 266 B) does not
// match yet and is kept here only as a lead (276 B at 16 codegen units, 213 B at 1).
// Layout facts from #115 (row sizes from the deallocation sizes, map offsets from the loads):
//   R1: L1Map of 104-byte rows at +0 (B-tree drop inline), L1Map of 72-byte rows at +0x20 (B-tree drop out of line)
//   R2: L1Map of 32-byte rows at +0, L1Map of 20-byte rows at +0x20 (both inline)
//   R3: 8 bytes without drop, L1Map of 16-byte rows at +8, L1Map of 40-byte rows at +0x28 (both inline)
// Row types are layout-equivalent stand-ins; the node types are not known. repr(C) fixes the field order.
// rows_* are never-inlined into_iter().collect() users that make rustc inline a B-tree drop (shared finding);
// pin and drop_two keep each record drop out of line; keep_72 is an extra user of the map whose B-tree drop #115 keeps out of line (build devices).
// codegen-units = 1 (Cargo.toml) is also a build device: with the B-tree helpers in the same module as the drop, the
// block layout is the one #115 has (deque branch as the fall-through). The unit split of the node is not known.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
type K104 = [u8; 20]; type V104 = [u64; 10];
type K72 = [u8; 24]; type V72 = [u64; 6];
type K32 = [u8; 20]; type V32 = u64;
type K20 = [u8; 16]; type V20 = u32;
type K16 = u64; type V16 = u64;
type K40 = u64; type V40 = [u64; 4];

#[repr(C)]
pub struct R1 { pub m1: L1Map<K104, V104>, pub m2: L1Map<K72, V72> }
#[repr(C)]
pub struct R2 { pub m1: L1Map<K32, V32>, pub m2: L1Map<K20, V20> }
#[repr(C)]
pub struct R3 { pub a: u64, pub m1: L1Map<K16, V16>, pub m2: L1Map<K40, V40> }

fn mk<K: Ord, V>(k: usize, key: K, v: V) -> L1Map<K, V> {
    if k > 2 { L1Map::Large(BTreeMap::from([(key, v)])) } else { L1Map::Small(VecDeque::from(vec![(key, v)])) }
}
#[inline(never)]
fn mk1(k: usize) -> R1 { R1 { m1: mk(k, [k as u8; 20], [1; 10]), m2: mk(k + 1, [2; 24], [3; 6]) } }
#[inline(never)]
fn mk2(k: usize) -> R2 { R2 { m1: mk(k, [k as u8; 20], 4), m2: mk(k + 1, [5; 16], 6) } }
#[inline(never)]
fn mk3(k: usize) -> R3 { R3 { a: k as u64, m1: mk(k, k as u64, 7), m2: mk(k + 1, 8, [9; 4]) } }

#[inline(never)]
fn rows_104(m: BTreeMap<K104, V104>) -> Vec<(K104, V104)> { m.into_iter().collect() }
#[inline(never)]
fn rows_32(m: BTreeMap<K32, V32>) -> Vec<(K32, V32)> { m.into_iter().collect() }
#[inline(never)]
fn rows_20(m: BTreeMap<K20, V20>) -> Vec<(K20, V20)> { m.into_iter().collect() }
#[inline(never)]
fn rows_16(m: BTreeMap<K16, V16>) -> Vec<(K16, V16)> { m.into_iter().collect() }
#[inline(never)]
fn rows_40(m: BTreeMap<K40, V40>) -> Vec<(K40, V40)> { m.into_iter().collect() }
#[inline(never)]
fn keep_72(s: L1Map<K72, V72>) -> usize { match &s { L1Map::Small(d) => d.len(), L1Map::Large(m) => m.len() } }

#[inline(never)]
fn pin<T>() -> usize { black_box(std::ptr::drop_in_place::<T> as *const () as usize) }
#[inline(never)]
fn drop_two<T>(a: T, b: T) { drop(black_box(a)); drop(black_box(b)); }

fn main() {
    let k = black_box(std::env::args().count());
    drop(black_box(mk1(k)));
    drop(black_box(mk2(k)));
    drop(black_box(mk3(k)));
    drop_two(mk1(k + 1), mk1(k + 2));
    drop_two(mk2(k + 1), mk2(k + 2));
    drop_two(mk3(k + 1), mk3(k + 2));
    println!("{} {} {}", pin::<R1>(), pin::<R2>(), pin::<R3>());
    println!("{}", keep_72(black_box(mk1(k + 3)).m2));
    println!("{}", keep_72(black_box(mk(k + 4, [1; 24], [2; 6]))));
    println!("{} {} {}", rows_104(black_box(BTreeMap::from([([k as u8; 20], [1; 10])]))).len(),
        rows_32(black_box(BTreeMap::from([([k as u8; 20], 1)]))).len(), rows_20(black_box(BTreeMap::from([([k as u8; 16], 1)]))).len());
    println!("{} {}", rows_16(black_box(BTreeMap::from([(k as u64, 1)]))).len(), rows_40(black_box(BTreeMap::from([(k as u64, [1; 4])]))).len());
}
