#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Partition A2 mixed BTreeMap layouts: insert over a (&str, f64) layout; remove/pop/retain/extract_if
//! (remove_kv_tracking and its emptied-root closures) over the key/value layouts of the BalancingContext windows the
//! #115 bodies call; FromIterator (sort + DedupSortedIter + bulk_push) over 16-byte-array/Vec<u8> and Vec<u8>/byte
//! layouts. Instantiated through fn pointers; predicates are fn-pointer types, never harness closures.
use core::hint::black_box;
use std::collections::btree_map::{self, BTreeMap};
use std::num::{NonZeroU32, NonZeroU64};
use std::ops::RangeFull;

#[inline(never)]
pub fn ins<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as fn(&mut BTreeMap<K, V>, K, V) -> Option<V>);
}

fn keep<K, V>(_: &K, _: &mut V) -> bool { true }

#[inline(never)]
pub fn rm<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::remove::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<V>);
    black_box(BTreeMap::<K, V>::remove_entry::<K> as fn(&mut BTreeMap<K, V>, &K) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_first as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::pop_last as fn(&mut BTreeMap<K, V>) -> Option<(K, V)>);
    black_box(BTreeMap::<K, V>::retain::<fn(&K, &mut V) -> bool> as fn(&mut BTreeMap<K, V>, fn(&K, &mut V) -> bool));
    black_box(<btree_map::ExtractIf<'static, K, V, RangeFull, fn(&K, &mut V) -> bool> as Iterator>::next
        as fn(&mut btree_map::ExtractIf<'static, K, V, RangeFull, fn(&K, &mut V) -> bool>) -> Option<(K, V)>);
    black_box(keep::<K, V> as fn(&K, &mut V) -> bool);
}
#[inline(never)]
pub fn rt<K: Ord + 'static, V: 'static>(m: &mut BTreeMap<K, V>) {
    m.retain(keep::<K, V> as fn(&K, &mut V) -> bool);
}
#[inline(never)]
pub fn ex<K: Ord + 'static, V: 'static>(m: &mut BTreeMap<K, V>) -> usize {
    m.extract_if(.., keep::<K, V> as fn(&K, &mut V) -> bool).count()
}

#[inline(never)]
pub fn fi<K: Ord + 'static, V: 'static>() {
    black_box(<BTreeMap<K, V> as FromIterator<(K, V)>>::from_iter::<Vec<(K, V)>> as fn(Vec<(K, V)>) -> BTreeMap<K, V>);
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}
#[inline(never)]
pub fn collect<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    let m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

type S = &'static str;
type B = &'static [u8];
fn a16(i: usize) -> [u8; 16] { [i as u8; 16] }
fn w16(i: usize) -> [u32; 4] { [i as u32; 4] }
fn h16(i: usize) -> [u16; 8] { [i as u16; 8] }
fn vb(i: usize) -> Vec<u8> { vec![i as u8] }
fn st(i: usize) -> String { i.to_string() }
fn bo(i: usize) -> bool { i & 1 == 0 }
fn by(i: usize) -> u8 { i as u8 }

pub fn run_all(n: usize) {
    let n = black_box(n);
    // insert over a 16-byte (ptr, len) key and f64 value (0x51d4530, 0x51d4df0)
    ins::<S, f64>();
    ins::<B, f64>();
    // remove_kv_tracking families (0x4d1c030, 0x4d20330, 0x4d24790, 0x4d29e00)
    rm::<[u8; 20], (NonZeroU32, u32, u32)>();
    rm::<u32, (u64, bool)>();
    rm::<[u8; 20], (NonZeroU64, u64, u64)>();
    let mut m1: BTreeMap<[u8; 20], (NonZeroU32, u32, u32)> = BTreeMap::new();
    let mut m2: BTreeMap<u32, (u64, bool)> = BTreeMap::new();
    let mut m3: BTreeMap<[u8; 20], (NonZeroU64, u64, u64)> = BTreeMap::new();
    rt(black_box(&mut m1));
    rt(black_box(&mut m2));
    rt(black_box(&mut m3));
    black_box(ex(black_box(&mut m1)) + ex(black_box(&mut m2)) + ex(black_box(&mut m3)));
    // FromIterator / bulk_push (0x4cdd8b0: 16-byte key, Vec<u8> value; 0x4ce07f0: Vec<u8> key, byte value)
    fi::<[u8; 16], Vec<u8>>();
    fi::<[u32; 4], Vec<u8>>();
    fi::<[u16; 8], Vec<u8>>();
    fi::<[u8; 16], String>();
    fi::<Vec<u8>, bool>();
    fi::<String, bool>();
    fi::<Vec<u8>, u8>();
    black_box(collect(n, a16, vb) + collect(n, w16, vb) + collect(n, h16, vb) + collect(n, a16, st));
    black_box(collect(n, vb, bo) + collect(n, st, bo) + collect(n, vb, by));
}
