#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::hint::black_box;

use foundation_hybrid_map_debug_4d9a780::{
    fmt_hybrid_map_ref, EntryKey, EntryValue, HybridMap,
};

struct Adapter<'a>(&'a HybridMap<EntryKey, EntryValue>);

impl<'a> fmt::Debug for Adapter<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_hybrid_map_ref(&self.0, f)
    }
}

fn main() {
    let mut ring = VecDeque::new();
    ring.push_back((EntryKey(1), EntryValue([0; 12])));
    let m1: HybridMap<EntryKey, EntryValue> = HybridMap::Small(ring);
    let mut btree = BTreeMap::new();
    btree.insert(EntryKey(2), EntryValue([1; 12]));
    let m2: HybridMap<EntryKey, EntryValue> = HybridMap::Large(btree);
    black_box((
        format!("{:?}", black_box(Adapter(&m1))),
        format!("{:?}", black_box(Adapter(&m2))),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn entry_stride_and_map_sizes_match_binary() {
        assert_eq!(size_of::<(EntryKey, EntryValue)>(), 0x68);
        assert_eq!(size_of::<HybridMap<EntryKey, EntryValue>>(), 0x20);
        assert_eq!(
            size_of::<foundation_hybrid_map_debug_4d9a780::HybridMapIter<'_, EntryKey, EntryValue>>(),
            0x48
        );
    }

    #[test]
    fn empty_small_and_large_maps_format_empty_braces() {
        let s: HybridMap<EntryKey, EntryValue> = HybridMap::Small(VecDeque::new());
        let l: HybridMap<EntryKey, EntryValue> = HybridMap::Large(BTreeMap::new());
        assert_eq!(format!("{:?}", Adapter(&s)), "{}");
        assert_eq!(format!("{:?}", Adapter(&l)), "{}");
    }

    #[test]
    fn wrapped_small_ring_formats_all_entries_in_order() {
        let mut ring = VecDeque::with_capacity(4);
        ring.push_back((EntryKey(10), EntryValue([1; 12])));
        ring.push_back((EntryKey(20), EntryValue([2; 12])));
        ring.pop_front();
        ring.push_back((EntryKey(30), EntryValue([3; 12])));
        ring.push_back((EntryKey(40), EntryValue([4; 12])));
        let m = HybridMap::Small(ring);
        let out = format!("{:?}", Adapter(&m));
        assert!(out.starts_with("{k20: "));
        assert!(out.contains("k30: "));
        assert!(out.ends_with('}'));
    }

    #[test]
    fn large_btree_map_formats_sorted_entries() {
        let mut b = BTreeMap::new();
        b.insert(EntryKey(7), EntryValue([7; 12]));
        b.insert(EntryKey(3), EntryValue([3; 12]));
        let m = HybridMap::Large(b);
        let out = format!("{:?}", Adapter(&m));
        let p3 = out.find("k3:").unwrap();
        let p7 = out.find("k7:").unwrap();
        assert!(p3 < p7);
        assert!(out.starts_with('{') && out.ends_with('}'));
    }
}
