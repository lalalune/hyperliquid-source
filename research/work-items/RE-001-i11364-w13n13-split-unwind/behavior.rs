// SPDX-License-Identifier: MIT
// Offline tests of the code-bound independent reconstruction, not captured execution.
#[path = "../RE-009-node115-abci-history-split-off/probe/split.rs"]
mod candidate;
use candidate::L1Map;
use std::collections::{BTreeMap, VecDeque};
fn keys(m: &L1Map<u64, [u64; 4]>) -> Vec<u64> {
    match m { L1Map::Small(v) => v.iter().map(|r|r.0).collect(),
              L1Map::Large(v) => v.keys().copied().collect() }
}
#[test]
fn ring_boundaries_and_wrapped_storage() {
    for len in [0, 1, 31, 32, 33, 64] {
        for key in [0, 1, 31, 32, 33, 63, 64, u64::MAX] {
            let mut ring=VecDeque::with_capacity(128);
            for n in 0..100 {ring.push_back((n,[n;4]));}
            for _ in 0..100 {ring.pop_front();}
            for n in 0..len {ring.push_back((n,[n;4]));}
            if len == 64 { assert!(!ring.as_slices().1.is_empty()); }
            let mut m=L1Map::Small(ring);
            let upper=m.split_off(&key);
            assert_eq!(keys(&m),(0..len).filter(|n|*n<key).collect::<Vec<_>>());
            assert_eq!(keys(&upper),(0..len).filter(|n|*n>=key).collect::<Vec<_>>());
            assert!(matches!(m,L1Map::Small(_)) && matches!(upper,L1Map::Small(_)));
        }
    }
}
#[test]
fn tree_demotion_is_strict_on_both_halves() {
    for len in [0,1,31,32,33,62,63,64,65] {
        for key in [0,1,30,31,32,33,63,64,u64::MAX] {
            let mut m=L1Map::Large((0..len).map(|n|(n,[n;4])).collect::<BTreeMap<_,_>>());
            let upper=m.split_off(&key);
            for (part,expected) in [(&m,(0..len).filter(|n|*n<key).collect::<Vec<_>>()),
                                    (&upper,(0..len).filter(|n|*n>=key).collect::<Vec<_>>())] {
                assert_eq!(keys(part),expected);
                assert_eq!(matches!(part,L1Map::Small(_)),expected.len()<32);
            }
        }
    }
}
#[test]
fn maximum_key_belongs_to_returned_half() {
    let mut m=L1Map::Small([(0,[0;4]),(u64::MAX,[1;4])].into_iter().collect());
    let upper=m.split_off(&u64::MAX);
    assert_eq!(keys(&m),vec![0]); assert_eq!(keys(&upper),vec![u64::MAX]);
    let upper2=m.split_off(&0); assert!(keys(&m).is_empty()); assert_eq!(keys(&upper2),vec![0]);
}
#[test]
fn moved_values_are_dropped_once() {
    use std::{cell::Cell,rc::Rc};
    struct Count(Rc<Cell<usize>>);
    impl Drop for Count {fn drop(&mut self){self.0.set(self.0.get()+1);}}
    for ring in [false,true] {
        let dropped=Rc::new(Cell::new(0));
        let rows=(0..65).map(|n|(n,Count(dropped.clone())));
        let mut m=if ring {L1Map::Small(rows.collect())} else {L1Map::Large(rows.collect())};
        let upper=m.split_off(&32);
        assert_eq!(dropped.get(),0); drop(m); assert_eq!(dropped.get(),32);
        drop(upper); assert_eq!(dropped.get(),65);
    }
}
