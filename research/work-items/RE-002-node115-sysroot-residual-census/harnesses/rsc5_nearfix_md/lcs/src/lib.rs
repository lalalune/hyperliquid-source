#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearfix round 5: BTreeMap<[u32; 5], [u8; 21]> clone and drop, each in its own #[inline(never)] context
//! function (rsc_b_h4 recipe), and clone-only, over std Copy arrays.
use core::hint::black_box;
use std::collections::BTreeMap;
#[inline(never)]
pub fn ctx_dm<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}
#[inline(never)]
pub fn ctx_clone<K: Copy + Ord + 'static, V: Copy + 'static>() {
    black_box(<BTreeMap<K, V> as Clone>::clone as fn(&BTreeMap<K, V>) -> BTreeMap<K, V>);
}
pub fn run_all(_n: usize) -> usize {
    ctx_clone::<[u32; 5], [u8; 21]>();
    ctx_dm::<[u32; 5], [u8; 21]>();
    ctx_clone::<([u32; 5],), ([u8; 21],)>();
    0
}
