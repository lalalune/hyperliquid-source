#![forbid(unsafe_code)]
use base::l1_map::L1Map;
use std::collections::{btree_map, BTreeMap};
use std::hint::black_box;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct KDrop(pub u64);
impl Drop for KDrop {
    #[inline(never)]
    fn drop(&mut self) { black_box(self.0); }
}

pub struct V56A {
    pub a: Option<Vec<u64>>,
    pub b: BTreeMap<u64, Vec<u64>>,
    pub c: u64,
}
pub type V24 = BTreeMap<u64, [u32; 3]>;

pub mod m1 {
    use super::*;
    #[inline(never)]
    pub fn first_64a(map: &mut BTreeMap<KDrop, V56A>) {
        std::mem::forget(map.pop_first()); std::mem::forget(map.pop_first());
        std::mem::forget(map.pop_first()); std::mem::forget(map.pop_first());
        std::mem::forget(map.pop_first());
    }
    #[inline(never)]
    pub fn first_32(map: &mut BTreeMap<u64, V24>) {
        std::mem::forget(map.pop_first()); std::mem::forget(map.pop_first());
        std::mem::forget(map.pop_first()); std::mem::forget(map.pop_first());
        std::mem::forget(map.pop_first());
    }
    #[inline(never)] pub fn pf_64a_ptr() -> fn(&mut BTreeMap<KDrop, V56A>) -> Option<(KDrop, V56A)> { BTreeMap::pop_first }
    #[inline(never)] pub fn pf_32_ptr() -> fn(&mut BTreeMap<u64, V24>) -> Option<(u64, V24)> { BTreeMap::pop_first }
    #[inline(never)] pub fn drop_kv1(x: (KDrop, V56A)) { black_box(x); }
    #[inline(never)] pub fn drop_kv2(x: (KDrop, V56A)) { black_box(x); }
    #[inline(never)] pub fn drop_bm64_1(x: BTreeMap<KDrop, V56A>) { black_box(x); }
    #[inline(never)] pub fn drop_bm64_2(x: BTreeMap<KDrop, V56A>) { black_box(x); }
}
pub mod m2 {
    use super::*;
    #[inline(never)] pub fn other_64a(map: &mut L1Map<KDrop, V56A>) -> Option<(KDrop, V56A)> { map.pop_first() }
    #[inline(never)] pub fn other_32(map: &mut L1Map<u64, V24>) -> Option<(u64, V24)> { map.pop_first() }
    #[inline(never)] pub fn drop_it1(it: btree_map::IntoIter<u64, V24>) { black_box(it); }
    #[inline(never)] pub fn drop_it2(it: btree_map::IntoIter<u64, V24>) { black_box(it); }
    #[inline(never)] pub fn drop_v24_it1(it: btree_map::IntoIter<u64, [u32; 3]>) { black_box(it); }
    #[inline(never)] pub fn drop_v24_it2(it: btree_map::IntoIter<u64, [u32; 3]>) { black_box(it); }
    #[inline(never)] pub fn drop_v24_1(m: V24) { black_box(m); }
    #[inline(never)] pub fn drop_v24_2(m: V24) { black_box(m); }
}
pub mod m3 {
    use super::*;
    #[inline(never)] pub fn fn_ptr_64a() -> fn(&mut L1Map<KDrop, V56A>) -> Option<(KDrop, V56A)> { L1Map::<KDrop, V56A>::pop_first }
    #[inline(never)] pub fn fn_ptr_32() -> fn(&mut L1Map<u64, V24>) -> Option<(u64, V24)> { L1Map::<u64, V24>::pop_first }
}
