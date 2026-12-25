// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use std::collections::BTreeMap;
use std::hint::black_box;

type Key = [u8; 20];
type Names = l1_map::L1Map<Key, String>;

pub fn keep() {
    black_box(Names::entry as *const ());
    black_box(erase::<Key, String> as *const ());
    black_box(BTreeMap::<Key, String>::remove::<Key> as *const ());
}
#[inline(never)]
fn tree_remove<K: Ord, V>(t: &mut BTreeMap<K, V>, k: &K) -> Option<V> {
    t.remove(k)
}

#[inline(never)]
pub fn erase<K: Ord, V>(names: &mut l1_map::L1Map<K, V>, key: &K) -> Option<V> {
    let removed = match names {
        l1_map::L1Map::Small(q) => {
            let i = q.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
            q.remove(i).map(|(_, v)| v)
        }
        l1_map::L1Map::Large(t) => tree_remove(t, key),
    };
    shrink(names, 32);
    removed
}
#[inline]
fn shrink<K: Ord, V>(names: &mut l1_map::L1Map<K, V>, threshold: usize) {
    if let l1_map::L1Map::Large(tree) = names
        && tree.len() < threshold
    {
        *names = l1_map::L1Map::Small(std::mem::take(tree).into_iter().collect());
    }
}

#[cfg(test)]
mod cases {
    use super::*;
    fn key(i: u8) -> Key {
        let mut k = [0; 20];
        k[19] = i;
        k
    }

    #[test]
    fn after_removal_boundary() {
        for n in [0, 31, 32, 33] {
            for i in [1, 250] {
                let mut names = Names::Large((0..n).map(|j| (key(j), j.to_string())).collect());
                let hit = i < n;
                let old = erase(&mut names, &key(i));
                assert_eq!(old, hit.then(|| i.to_string()));
                let left = n - u8::from(hit);
                assert_eq!(names.len(), usize::from(left));
                assert_eq!(names.is_large(), left >= 32);
                for j in 0..n {
                    assert_eq!(names.get(&key(j)).cloned(), (j != i).then(|| j.to_string()));
                }
            }
        }
    }

    #[test]
    fn wrap_and_transfer() {
        use std::collections::VecDeque;
        for i in [1, 6, 99] {
            let mut q = VecDeque::with_capacity(8);
            for _ in 0..5 {
                q.push_back((key(0), String::new()));
            }
            q.push_back((key(0), "0".to_owned()));
            q.drain(..5);
            q.extend((1..8).map(|j| (key(j), j.to_string())));
            assert!(!q.as_slices().1.is_empty());
            let before = q.get(i as usize).map(|r| r.1.as_ptr());
            let mut names = Names::Small(q);
            let old = erase(&mut names, &key(i));
            assert_eq!(old.as_ref().map(|v| v.as_ptr()), before);
            let Names::Small(rest) = names else { panic!() };
            assert!(
                rest.into_iter()
                    .eq((0..8).filter(|&j| j != i).map(|j| (key(j), j.to_string())))
            );
        }
    }
}
