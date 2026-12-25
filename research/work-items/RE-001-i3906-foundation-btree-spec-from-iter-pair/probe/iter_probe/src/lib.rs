#![forbid(unsafe_code)]
//! Node #115 foundation (`#3906`) `SpecFromIterNested::from_iter` for collecting
//! `BTreeMap<u32, Vec<[u64; 2]>>` into `Vec<(u32, Vec<[u64; 2]>)>` (`0x5b908b0` & `0x5b9ed90`).

use std::collections::BTreeMap;

#[cfg(not(feature = "control_u64_key"))]
pub type Key = u32;
#[cfg(feature = "control_u64_key")]
pub type Key = u64;

pub type Entry = [u64; 2];

pub mod a {
    use super::*;
    #[inline(never)]
    pub fn collect_btree_entries(map: BTreeMap<Key, Vec<Entry>>) -> Vec<(Key, Vec<Entry>)> {
        map.into_iter().collect()
    }
}

pub mod b {
    use super::*;
    #[inline(never)]
    pub fn collect_btree_entries(map: BTreeMap<Key, Vec<Entry>>) -> Vec<(Key, Vec<Entry>)> {
        map.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_sorted_entries_preserving_inner_allocations() {
        let mut map: BTreeMap<Key, Vec<Entry>> = BTreeMap::new();
        let v10 = vec![[1, 2], [3, 4]];
        let ptr10 = v10.as_ptr();
        let v2 = vec![[9, 10]];
        let ptr2 = v2.as_ptr();
        map.insert(10, v10);
        map.insert(2, v2);
        map.insert(5, Vec::new());

        let out = a::collect_btree_entries(map);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].0, 2);
        assert_eq!(out[0].1.as_ptr(), ptr2);
        assert_eq!(out[1].0, 5);
        assert!(out[1].1.is_empty());
        assert_eq!(out[2].0, 10);
        assert_eq!(out[2].1.as_ptr(), ptr10);
        assert_eq!(out[2].1, vec![[1, 2], [3, 4]]);
    }

    #[test]
    fn collects_empty_map() {
        assert!(a::collect_btree_entries(BTreeMap::new()).is_empty());
        assert!(b::collect_btree_entries(BTreeMap::new()).is_empty());
    }
}
