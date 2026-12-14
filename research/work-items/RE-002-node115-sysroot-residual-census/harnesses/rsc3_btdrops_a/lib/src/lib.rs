//! std-only drop glue for BTreeMaps whose values hold a niche-packed enum of a Vec or a nested BTreeMap,
//! with key and value layouts solved from the LeafNode offsets of residual node #115 drop-glue FDEs.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::hint::black_box;
use std::collections::{btree_map, BTreeMap};
use std::sync::Arc;

pub type K20 = [u8; 20];
/// Vec variant carries an extra word so the nested map is packed into the Vec capacity niche.
pub type EA = Result<BTreeMap<u64, u64>, (Vec<[u64; 2]>, u64)>;
pub type EB = Result<BTreeMap<u64, [u64; 4]>, (Vec<u64>, u64)>;
pub type EC = Result<BTreeMap<u32, [u64; 5]>, (Vec<[u64; 2]>, u64)>;
pub type OM = Option<BTreeMap<[u64; 4], [u64; 4]>>;
pub type V56B = (EB, [u64; 3]);
pub type V56C = (EC, [u64; 3]);
pub type V64 = (String, EB, u64);

macro_rules! dp {
    ($($t:ty),* $(,)?) => { $( black_box(core::ptr::drop_in_place::<$t> as unsafe fn(*mut $t)); )* };
}

#[inline(never)]
pub fn glue() {
    dp!(EA, EB, EC, OM);
    dp!(BTreeMap<K20, EA>, btree_map::IntoIter<K20, EA>);
    dp!(BTreeMap<K20, V56B>, btree_map::IntoIter<K20, V56B>);
    dp!(BTreeMap<[u64; 2], V56C>, btree_map::IntoIter<[u64; 2], V56C>);
    dp!(BTreeMap<u32, V64>, btree_map::IntoIter<u32, V64>);
    dp!(BTreeMap<[u8; 32], String>);
    dp!(BTreeMap<[u64; 4], String>);
}

#[inline(never)]
pub fn rm(m: &mut BTreeMap<u64, [u32; 4]>, k: u64) -> Option<[u32; 4]> {
    m.remove(&k)
}
#[inline(never)]
pub fn rm2(m: &mut BTreeMap<u64, [u32; 4]>, k: u64) -> Option<(u64, [u32; 4])> {
    m.remove_entry(&k)
}
#[inline(never)]
pub fn pf(m: &mut BTreeMap<u64, (Arc<u64>, Arc<String>)>) -> Option<(u64, (Arc<u64>, Arc<String>))> {
    m.pop_first()
}
#[inline(never)]
pub fn pf2(m: &mut BTreeMap<u64, (Arc<u64>, Arc<String>)>) -> Option<(u64, (Arc<u64>, Arc<String>))> {
    m.pop_last()
}

pub fn run_all(n: usize) -> usize {
    glue();
    let mut m: BTreeMap<u64, [u32; 4]> = BTreeMap::new();
    m.insert(n as u64, [n as u32; 4]);
    let mut t = match rm(black_box(&mut m), n as u64) { Some(v) => v[0] as usize, None => 0 };
    t += match rm2(black_box(&mut m), 3) { Some(v) => v.0 as usize, None => 0 };
    let mut p: BTreeMap<u64, (Arc<u64>, Arc<String>)> = BTreeMap::new();
    p.insert(1, (Arc::new(2), Arc::new(String::new())));
    t += match pf(black_box(&mut p)) { Some(v) => v.0 as usize, None => 0 };
    t += match pf2(black_box(&mut p)) { Some(v) => v.0 as usize, None => 0 };
    let mut a: BTreeMap<K20, EA> = BTreeMap::new();
    a.insert([n as u8; 20], Err((vec![[1, 2]], 3)));
    t += black_box(a).len();
    t
}
