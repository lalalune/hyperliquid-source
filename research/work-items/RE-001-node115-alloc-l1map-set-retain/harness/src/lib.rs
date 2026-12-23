//! RE-001 alloc: BTreeSet<[u8; 20]>::retain with an L1Map contains_key predicate, node #115 0x24516c0, 0x51ea850 and
//! 0x51eacf0 (ExtractIfInner::next, 756 B each). ex_btree copies the BTree probe of RE-002-node115-rust-vendor-wave7-census so
//! that retain, next and remove_kv_tracking stay separate functions; it and drive are harness callers, not node code. The key
//! and value types are layout stand-ins. All names are ours. MIT.
#![allow(dead_code)]
mod l1_map;
pub use l1_map::L1Map;
use std::hint::black_box;
use std::collections::{BTreeMap, BTreeSet};
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub fn known<'a>(m: &'a L1Map<[u8; 20], [u64; 4]>) -> impl FnMut(&[u8; 20]) -> bool + 'a {
    move |k| m.contains_key(k)
}
#[inline(never)]
fn ex_btree(pairs: Vec<([u8; 20], [u64; 4])>, k_mid: [u8; 20], cell: &L1Map<[u8; 20], [u64; 4]>) {
    let mut m: BTreeMap<[u8; 20], [u64; 4]> = pairs.iter().cloned().collect();
    for (k, v) in pairs.iter() {
        m.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let _ = black_box(m.range::<[u8; 20], _>(..&k_mid).count());
    let mut r = m.split_off(&k_mid);
    m.append(&mut r);
    m.retain(|k, _| k <= &k_mid);
    let m2 = m.clone();
    let _ = black_box((m.pop_first(), m.pop_last(), m.remove(&k_mid)));
    let _ = black_box(m2.into_iter().count());
    let mut s: BTreeSet<[u8; 20]> = pairs.into_iter().map(|(k, _)| k).collect();
    let mut sr = s.split_off(&k_mid);
    s.append(&mut sr);
    s.retain(known(cell));
    let _ = black_box((s.remove(&k_mid), s.pop_first(), s.pop_last(), s.clone()));
}
#[unsafe(no_mangle)]
pub fn drive(p: Vec<([u8; 20], [u64; 4])>, k: [u8; 20], c: &L1Map<[u8; 20], [u64; 4]>) { ex_btree(p, k, c) }
