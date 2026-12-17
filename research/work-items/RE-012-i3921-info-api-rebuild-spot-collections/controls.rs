// MIT. Offline behavioral controls for the licensed alloc monomorphizations.
use std::collections::{BTreeMap, VecDeque};
#[test]
fn insertion_all_splits_and_indices_preserves_bits() {
    let bits = [0, 1u64 << 63, 0x7ff8000000000042, 0xfff0000000000000];
    for len in 0..33 {
        for shift in 0..40 {
            for index in 0..=len {
                let mut q = VecDeque::with_capacity(len + 1);
                for _ in 0..shift { q.push_back((u64::MAX, 0.0)); q.pop_front(); }
                for k in 0..len { q.push_back((k as u64, f64::from_bits(bits[k % 4]))); }
                // Rotate nonempty storage to exercise real wrapping with retained elements.
                for _ in 0..shift { if let Some(v) = q.pop_front() { q.push_back(v); } }
                let mut expected: Vec<_> = q.iter().map(|&(k,v)|(k,v.to_bits())).collect();
                expected.insert(index, (u64::MAX, bits[2]));
                q.insert(index, (u64::MAX, f64::from_bits(bits[2])));
                assert_eq!(q.iter().map(|&(k,v)|(k,v.to_bits())).collect::<Vec<_>>(),expected);
            }
        }
    }
}
#[test]
fn invalid_index_panics_before_mutation() {
    for len in 0..33 {
        let mut q:VecDeque<_>=(0..len).map(|k|(k as u64,k as f64)).collect();
        let old=q.clone();
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||q.insert(len+1,(99,1.0))));
        assert!(result.is_err());assert_eq!(q,old);
    }
}
#[test]
fn tree_collection_sort_replace_and_payload() {
    let input=[(u64::MAX,0x7ff8000000000042),(0,0),(5,1u64<<63),(5,1),(0,0xfff0000000000000)];
    let map:BTreeMap<_,_>=input.into_iter().map(|(k,v)|(k,f64::from_bits(v))).collect();
    let rows:Vec<_>=map.into_iter().collect();
    assert_eq!(rows.into_iter().map(|(k,v)|(k,v.to_bits())).collect::<Vec<_>>(),[(0,0xfff0000000000000),(5,1),(u64::MAX,0x7ff8000000000042)]);
    let empty:BTreeMap<u64,f64>=BTreeMap::new();assert!(empty.into_iter().collect::<Vec<_>>().is_empty());
}
