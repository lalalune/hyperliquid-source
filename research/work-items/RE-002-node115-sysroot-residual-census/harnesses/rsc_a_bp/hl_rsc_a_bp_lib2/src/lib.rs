//! Partition A bulk_push layouts, collect + remove profile (bulk_steal_left kept out of line).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::num::{NonZeroU32, NonZeroU64};

/// Layout stand-ins: plain types with derived impls only.
pub mod standin {
    use std::num::NonZeroU32;
    /// A fieldless six-variant enum (niche values 6..=255).
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum E6 { A, B, C, D, E, F }
    /// 64-byte key: three u64, a 32-byte array and a six-variant enum byte at offset 56.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct K6 { pub a: u64, pub b: u64, pub kind: E6, pub c: u64, pub hash: [u8; 32] }
    /// 48-byte value with a NonZeroU32 niche at offset 36.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    #[repr(C)]
    pub struct V8 { pub a: [u64; 4], pub b: u32, pub c: NonZeroU32, pub d: u64 }
    /// 16-byte two-variant key: tag byte, u8 payload at 1, u64 at 8 (second variant compares the u64 first).
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub enum KE { A(u8), B(u64, u8) }
    /// 32-byte key: a 20-byte array compared before a u64 that the struct layout places first.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    pub struct K3 { pub a: [u8; 20], pub x: u64 }
}
use standin::*;

fn nz32(i: usize) -> NonZeroU32 { NonZeroU32::new(i as u32 | 1).unwrap() }
fn nz64(i: usize) -> NonZeroU64 { NonZeroU64::new(i as u64 | 1).unwrap() }
fn k_u32(i: usize) -> u32 { i as u32 }
fn k_u64(i: usize) -> u64 { i as u64 }
fn k_i64(i: usize) -> i64 { i as i64 }
fn k_a20(i: usize) -> [u8; 20] { let mut a = [0u8; 20]; a[0] = i as u8; a }
fn k_ip(i: usize) -> (IpAddr, u16) { (IpAddr::V4(Ipv4Addr::new(10, 0, 0, i as u8)), i as u16) }
fn k_k6(i: usize) -> K6 { K6 { a: i as u64, b: 0, kind: if i & 1 == 0 { E6::A } else { E6::F }, c: 0, hash: [0; 32] } }
fn k_ke(i: usize) -> KE { if i & 1 == 0 { KE::A(i as u8) } else { KE::B(i as u64, 0) } }
fn v_u64(i: usize) -> u64 { i as u64 }
fn v_nz64(i: usize) -> NonZeroU64 { nz64(i) }
fn v_u64b(i: usize) -> (u64, bool) { (i as u64, i & 1 == 0) }
fn v_nz3(i: usize) -> (NonZeroU32, u32, u32) { (nz32(i), i as u32, 0) }
fn v_unzu(i: usize) -> (u64, NonZeroU32, u64) { (i as u64, nz32(i), 0) }
fn v_nz64x3(i: usize) -> (NonZeroU64, u64, u64) { (nz64(i), i as u64, 0) }
fn v_big104(i: usize) -> ([u64; 4], u16, bool, [u8; 5], [u64; 8]) { ([i as u64; 4], 0, i & 1 == 0, [0; 5], [0; 8]) }
fn v_a5(i: usize) -> [u64; 5] { [i as u64; 5] }
fn v_a4(i: usize) -> [u64; 4] { [i as u64; 4] }
fn v_v8(i: usize) -> V8 { V8 { a: [i as u64; 4], b: 0, c: nz32(i), d: 0 } }
fn v_ou64a3(i: usize) -> (Option<u64>, [u64; 3]) { (Some(i as u64), [0; 3]) }
fn k_k3(i: usize) -> K3 { K3 { a: k_a20(i), x: i as u64 } }
fn v_u3b(i: usize) -> (u64, u64, u64, bool) { (i as u64, 0, 0, i & 1 == 0) }

/// FromIterator (sort + DedupSortedIter + bulk_push), iteration and drop of a BTreeMap<K, V>;
/// the remove profile also removes one key, so BalancingContext::bulk_steal_left has a second caller.
#[inline(never)]
pub fn collect_remove<K: Ord, V>(n: usize, fk: fn(usize) -> K, fv: fn(usize) -> V) -> usize {
    let mut v: Vec<(K, V)> = Vec::with_capacity(n);
    for i in 0..n {
        v.push((fk(i), fv(i)));
    }
    #[allow(unused_mut)]
    let mut m: BTreeMap<K, V> = black_box(v).into_iter().collect();
    let mut acc = 0;
    if m.remove(&fk(0)).is_some() {
        acc += 1;
    }
    for kv in m.iter() {
        black_box(kv);
        acc += 1;
    }
    drop(m);
    acc
}

pub fn run_all(n: usize) -> usize {
    let n = black_box(n);
    let mut acc = 0usize;
    acc = acc.wrapping_add(collect_remove(n, k_u32, v_u64b));        // F1  (0x1d0e4d0)
    acc = acc.wrapping_add(collect_remove(n, k_a20, v_nz3));         // F2  (0x1cdaa00)
    acc = acc.wrapping_add(collect_remove(n, k_k3, v_nz3));          // F3  (0x1ce01f0)
    acc = acc.wrapping_add(collect_remove(n, k_a20, v_unzu));        // F4  (0x1cef930)
    acc = acc.wrapping_add(collect_remove(n, k_u64, v_big104));      // F5  (0x1cd73f0)
    acc = acc.wrapping_add(collect_remove(n, k_k6, v_a5));           // F6  (0x1cf9910)
    acc = acc.wrapping_add(collect_remove(n, k_a20, v_v8));          // F8  (0x1d0ca40)
    acc = acc.wrapping_add(collect_remove(n, k_ip, v_u64));          // F9  (0x1d24080)
    acc = acc.wrapping_add(collect_remove(n, k_a20, v_nz64));        // F10 (0x1d42c10)
    acc = acc.wrapping_add(collect_remove(n, k_u32, v_u3b));         // F13 (0x1d2aee0)
    acc = acc.wrapping_add(collect_remove(n, k_ke, v_u64));          // F7  (0x1d00970)
    acc = acc.wrapping_add(collect_remove(n, k_ke, v_a4));           // F11 (0x1d24820)
    acc = acc.wrapping_add(collect_remove(n, k_ke, v_ou64a3));       // F12 (0x1d27960)
    acc = acc.wrapping_add(collect_remove(n, k_i64, v_nz3));    // F14 (0x1d198c0, matched-type 1440 variant)
    acc = acc.wrapping_add(collect_remove(n, k_a20, v_nz64x3)); // F4b (0x3546ba0, matched-type 1475 variant)
    acc
}
