//! Partition A clone_subtree layouts: BTreeMap<K, V> / BTreeSet<K> insert + clone + drop over std key/value
//! types whose Clone impls are std's own (field-wise tuple clones, Copy array clones).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

/// insert, clone (clone_subtree), drop.
#[inline(never)]
pub fn clone_map<K: Ord + Clone, V: Clone>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(fk(i), fv(i));
    }
    let c = black_box(m.clone());
    let acc = c.len();
    drop(c);
    drop(m);
    acc
}

/// insert, clone (clone_subtree with SetValZST values), drop.
#[inline(never)]
pub fn clone_set<K: Ord + Clone>(n: usize, fk: fn(usize) -> K) -> usize {
    let mut s: BTreeSet<K> = BTreeSet::new();
    for i in 0..n {
        s.insert(fk(i));
    }
    let c = black_box(s.clone());
    let acc = c.len();
    drop(c);
    drop(s);
    acc
}

/// insert, clone, consume both maps by value (IntoIter::next + IntoIter drop keep dying_next out of line).
#[inline(never)]
pub fn clone_consume<K: Ord + Clone, V: Clone>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(fk(i), fv(i));
    }
    let c = black_box(m.clone());
    let mut acc = 0;
    for (k, v) in c {
        black_box((&k, &v));
        acc += 1;
    }
    let mut it = m.into_iter();
    if let Some(x) = it.next() {
        black_box(&x);
    }
    drop(it);
    acc
}

/// as clone_map, but both maps are dropped through a Vec owner.
#[inline(never)]
pub fn clone_drop2<K: Ord + Clone, V: Clone>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut m: BTreeMap<K, V> = BTreeMap::new();
    for i in 0..n {
        m.insert(fk(i), fv(i));
    }
    let c = black_box(m.clone());
    let acc = c.len();
    let v = vec![c, m];
    drop(black_box(v));
    acc
}

/// set variant of clone_consume.
#[inline(never)]
pub fn set_consume<K: Ord + Clone>(n: usize, fk: fn(usize) -> K) -> usize {
    let mut s: BTreeSet<K> = BTreeSet::new();
    for i in 0..n {
        s.insert(fk(i));
    }
    let c = black_box(s.clone());
    let mut acc = 0;
    for k in c {
        black_box(&k);
        acc += 1;
    }
    let mut it = s.into_iter();
    if let Some(x) = it.next() {
        black_box(&x);
    }
    drop(it);
    acc
}

/// set variant of clone_drop2.
#[inline(never)]
pub fn set_drop2<K: Ord + Clone>(n: usize, fk: fn(usize) -> K) -> usize {
    let mut s: BTreeSet<K> = BTreeSet::new();
    for i in 0..n {
        s.insert(fk(i));
    }
    let c = black_box(s.clone());
    let acc = c.len();
    let v = vec![c, s];
    drop(black_box(v));
    acc
}

fn a16(i: usize) -> [u8; 16] { let mut a = [0u8; 16]; a[0] = i as u8; a }
fn a20(i: usize) -> [u8; 20] { let mut a = [0u8; 20]; a[0] = i as u8; a }
fn k_u64(i: usize) -> u64 { i as u64 }
fn k_u64x2(i: usize) -> (u64, u64) { (i as u64, 0) }
fn k_arr2(i: usize) -> [u64; 2] { [i as u64, 0] }
fn k_u3b(i: usize) -> (u64, u64, u64, bool) { (i as u64, 0, 0, false) }
fn k_u3u8(i: usize) -> (u64, u64, u64, u8) { (i as u64, 0, 0, 0) }
fn k_a20a12(i: usize) -> ([u8; 20], [u8; 12]) { (a20(i), [0; 12]) }
fn k_a20u3(i: usize) -> ([u8; 20], [u32; 3]) { (a20(i), [0; 3]) }
static NAMES: [&str; 2] = ["a", "bc"];
fn k_str(i: usize) -> &'static str { NAMES[i & 1] }
fn v_str_u64_b(i: usize) -> (&'static str, u64, bool) { (NAMES[i & 1], 0, false) }
fn v_str_u64_u8(i: usize) -> (&'static str, u64, u8) { (NAMES[i & 1], 0, 0) }
fn v_str_u32(i: usize) -> (&'static str, u32) { (NAMES[i & 1], 0) }
fn v_c3s(i: usize) -> (&'static str, f64, u64, u64, u32) { (NAMES[i & 1], 0.0, 0, 0, 0) }
fn v_c2s(i: usize) -> (&'static str, u64, f64, u16, u8) { (NAMES[i & 1], 0, 0.0, 0, 0) }
fn v_c2sb(i: usize) -> (&'static str, u64, f64, u16, bool) { (NAMES[i & 1], 0, 0.0, 0, false) }
fn v_unit(_: usize) {}
fn v_f64(i: usize) -> f64 { i as f64 }
fn v_u64(i: usize) -> u64 { i as u64 }
fn v_u3b(i: usize) -> (u64, u64, u64, bool) { (i as u64, 0, 0, false) }
fn v_u3u8(i: usize) -> (u64, u64, u64, u8) { (i as u64, 0, 0, 0) }
fn v_uuu32(i: usize) -> (u64, u64, u32) { (i as u64, 0, 0) }
fn v_c3a(i: usize) -> ([u8; 16], f64, u64, u64, u32) { (a16(i), 0.0, 0, 0, 0) }
fn v_c3b(i: usize) -> ((u64, u64), f64, u64, u64, u32) { ((i as u64, 0), 0.0, 0, 0, 0) }
fn v_c2a(i: usize) -> ([u8; 16], u64, f64, u16, u8) { (a16(i), 0, 0.0, 0, 0) }
fn v_c2b(i: usize) -> ([u8; 16], u64, f64, u16, bool) { (a16(i), 0, 0.0, 0, false) }

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    acc = acc.wrapping_add(clone_map(n, k_u64x2, v_f64));   // C1 (0x2460860)
    acc = acc.wrapping_add(clone_map(n, k_arr2, v_f64));
    acc = acc.wrapping_add(clone_map(n, a16, v_f64));
    acc = acc.wrapping_add(clone_map(n, k_u3b, v_u64));     // C5 (0x3921d90)
    acc = acc.wrapping_add(clone_map(n, k_u3u8, v_u64));
    acc = acc.wrapping_add(clone_map(n, k_u64, v_u3b));
    acc = acc.wrapping_add(clone_map(n, k_u64, v_u3u8));
    acc = acc.wrapping_add(clone_map(n, a20, v_uuu32));     // C10 (0x522ea30)
    acc = acc.wrapping_add(clone_map(n, k_u64, v_c3a));     // C3 (0x246c500)
    acc = acc.wrapping_add(clone_map(n, k_u64, v_c3b));
    acc = acc.wrapping_add(clone_map(n, a16, v_c2a));       // C2 (0x245c420)
    acc = acc.wrapping_add(clone_map(n, a16, v_c2b));
    acc = acc.wrapping_add(clone_set(n, k_a20a12));         // C7 (0x521dc40)
    acc = acc.wrapping_add(clone_set(n, k_a20u3));
    acc = acc.wrapping_add(clone_map(n, k_str, v_f64));         // C1 &str key
    acc = acc.wrapping_add(clone_map(n, k_u64, v_str_u64_b));   // C5 &str value
    acc = acc.wrapping_add(clone_map(n, k_u64, v_str_u64_u8));
    acc = acc.wrapping_add(clone_map(n, a20, v_str_u32));       // C10 &str value
    acc = acc.wrapping_add(clone_map(n, k_u64, v_c3s));         // C3 &str value
    acc = acc.wrapping_add(clone_map(n, k_str, v_c2s));         // C2 &str key and value
    acc = acc.wrapping_add(clone_map(n, k_str, v_c2sb));
    acc = acc.wrapping_add(clone_map(n, k_a20a12, v_unit));     // C7 as BTreeMap<K, ()>
    acc = acc.wrapping_add(run_b(n));
    acc
}

/// C1 and C7 under the consuming and double-owner drop profiles.
pub fn run_b(n: usize) -> usize {
    let mut acc = 0usize;
    acc = acc.wrapping_add(clone_consume(n, k_str, v_f64));
    acc = acc.wrapping_add(clone_drop2(n, k_str, v_f64));
    acc = acc.wrapping_add(clone_consume(n, a16, v_f64));
    acc = acc.wrapping_add(clone_drop2(n, a16, v_f64));
    acc = acc.wrapping_add(set_consume(n, k_a20a12));
    acc = acc.wrapping_add(set_drop2(n, k_a20a12));
    acc
}
