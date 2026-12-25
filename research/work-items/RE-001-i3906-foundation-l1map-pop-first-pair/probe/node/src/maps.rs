use base::l1_map::L1Map;
use std::collections::{btree_map, BTreeMap};
use std::hint::black_box;

pub type V24 = BTreeMap<u64, [u32; 3]>;

pub mod pf {
    use super::*;
    #[inline(never)]
    pub fn first(map: &mut BTreeMap<u64, V24>) {
        std::mem::forget(map.pop_first()); std::mem::forget(map.pop_first());
        std::mem::forget(map.pop_first()); std::mem::forget(map.pop_first());
        std::mem::forget(map.pop_first());
    }
    #[inline(never)]
    pub fn pf_ptr() -> fn(&mut BTreeMap<u64, V24>) -> Option<(u64, V24)> { BTreeMap::pop_first }
}

#[inline(never)]
pub fn other(map: &mut L1Map<u64, V24>, a: V24, b: V24) -> Option<(u64, V24)> {
    map.insert(1, a);
    map.pop_first();
    map.clear();
    map.insert(2, b);
    map.clear();
    map.pop_first()
}

#[inline(never)]
pub fn caller2(map: &mut L1Map<u64, V24>) -> Option<(u64, V24)> { map.pop_first() }
#[inline(never)]
pub fn pop_ptr() -> fn(&mut L1Map<u64, V24>) -> Option<(u64, V24)> { L1Map::<u64, V24>::pop_first }

#[inline(never)] pub fn drop_v24_it1(it: btree_map::IntoIter<u64, [u32; 3]>) { black_box(it); }
#[inline(never)] pub fn drop_v24_it2(it: btree_map::IntoIter<u64, [u32; 3]>) { black_box(it); }
#[inline(never)] pub fn drop_it1(it: btree_map::IntoIter<u64, V24>) { black_box(it); }
#[inline(never)] pub fn drop_it2(it: btree_map::IntoIter<u64, V24>) { black_box(it); }

// Peer module preserving the crate CGU balance between `maps::other` and `maps::pf`.
pub mod rm {
    use super::*;
    pub type K24 = [u8; 20];
    #[inline(never)] pub fn rm_bm(m: &mut BTreeMap<K24, String>, k: &K24) {
        std::mem::forget(m.remove(k)); std::mem::forget(m.remove(k));
        std::mem::forget(m.remove(k)); std::mem::forget(m.remove(k));
    }
    #[inline(never)] pub fn rm_bm_ptr() -> fn(&mut BTreeMap<K24, String>, &K24) -> Option<String> { BTreeMap::remove }
    #[inline(never)] pub fn rm_l1(m: &mut L1Map<K24, String>, k: &K24) -> Option<String> { m.remove(k) }
    #[inline(never)] pub fn rm_ptr() -> fn(&mut L1Map<K24, String>, &K24) -> Option<String> { L1Map::<K24, String>::remove }
}
