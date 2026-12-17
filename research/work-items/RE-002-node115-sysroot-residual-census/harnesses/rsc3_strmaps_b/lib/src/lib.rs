//! strmaps round 3 (collect profile, default codegen-units): BTreeMap<K, V>::from_iter (stable sort,
//! DedupSortedIter, bulk_push), iteration and drop over key/value types solved from #115 bulk_push bodies:
//! - String -> Option<u64>: leaf 0x1c8 (vals at 0, keys at 0xb8); the Peekable tag is the Option tag
//!   (2 and 3 are the outer Nones); keys compared with bcmp (0x1d10590, 0x35890c0, 0x4d11f20).
//! - u64 -> Vec<16-byte Copy>: leaf 0x170 (keys at 8, vals at 0x60) (0x3571000, 0x4cc1f80).
//! - u32 -> (String, Vec<16-byte Copy>): leaf 0x248 (vals at 0, keys at 0x218) (0x2ecd050).
//! Keys and values come from fn pointers, never from harness closures in std generic arguments.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;

#[inline(never)]
pub fn collect<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    #[allow(unused_mut)]
    let mut m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

fn s(i: usize) -> String { i.to_string() }
fn k_u64(i: usize) -> u64 { i as u64 }
fn k_i64(i: usize) -> i64 { i as i64 }
fn k_u32(i: usize) -> u32 { i as u32 }
fn k_i32(i: usize) -> i32 { i as i32 }
fn v_ou64(i: usize) -> Option<u64> { if i & 1 == 0 { None } else { Some(i as u64) } }
fn v_oi64(i: usize) -> Option<i64> { if i & 1 == 0 { None } else { Some(i as i64) } }
fn v_of64(i: usize) -> Option<f64> { if i & 1 == 0 { None } else { Some(i as f64) } }
fn v_va2(i: usize) -> Vec<[u64; 2]> { vec![[i as u64; 2]] }
fn v_vt2(i: usize) -> Vec<(u64, u64)> { vec![(i as u64, 0)] }
fn v_vu128(i: usize) -> Vec<u128> { vec![i as u128] }
fn v_sva2(i: usize) -> (String, Vec<[u64; 2]>) { (s(i), v_va2(i)) }
fn v_svt2(i: usize) -> (String, Vec<(u64, u64)>) { (s(i), v_vt2(i)) }
fn v_va2s(i: usize) -> (Vec<[u64; 2]>, String) { (v_va2(i), s(i)) }

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    acc = acc.wrapping_add(collect(n, s, v_ou64));
    acc = acc.wrapping_add(collect(n, s, v_oi64));
    acc = acc.wrapping_add(collect(n, s, v_of64));
    acc = acc.wrapping_add(collect(n, k_u64, v_va2));
    acc = acc.wrapping_add(collect(n, k_u64, v_vt2));
    acc = acc.wrapping_add(collect(n, k_i64, v_vu128));
    acc = acc.wrapping_add(collect(n, k_u32, v_sva2));
    acc = acc.wrapping_add(collect(n, k_i32, v_svt2));
    acc = acc.wrapping_add(collect(n, k_u32, v_va2s));
    acc
}
