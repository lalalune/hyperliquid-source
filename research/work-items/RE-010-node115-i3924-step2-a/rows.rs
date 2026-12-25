// SPDX-License-Identifier: MIT
//! Action 19, specialization of the MIT node115-base hybrid map.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;

use std::collections::BTreeMap;
use std::hint::black_box;

type Key = [u8; 20];
type Names = l1_map::L1Map<Key, String>;
type Tree = BTreeMap<Key, String>;

// Retain the actual implementation and the underlying method in the same build.
// In particular there is no separate non-inlined tree adapter on this path.
pub fn keep() {
    black_box(Names::entry as *const ());
    black_box(Names::remove as *const ());
    black_box(Tree::remove::<Key> as *const ());
}

#[cfg(test)]
mod cases {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    // Test binary only, single threaded. Observe the two node sizes without
    // decoding a private Rust layout or retaining any pointer after release.
    struct Observe;
    #[global_allocator]
    static ALLOC: Observe = Observe;
    static INTERNAL: AtomicUsize = AtomicUsize::new(0);
    static LEAF: AtomicUsize = AtomicUsize::new(0);

    // SAFETY: All requests and original layouts are passed to System unchanged.
    // Counting uses only atomic operations, with no formatting or allocation.
    unsafe impl GlobalAlloc for Observe {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            match layout.size() {
                0x250 => {
                    INTERNAL.fetch_add(1, Relaxed);
                }
                0x1f0 => {
                    LEAF.fetch_add(1, Relaxed);
                }
                _ => {}
            }
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    fn key(n: u8) -> Key {
        let mut k = [0x47; 20];
        k[19] = n;
        k
    }

    fn tree(n: u8) -> Tree {
        let mut t = Tree::new();
        for i in 0..n {
            t.insert(
                key(i),
                if i == 0 {
                    String::new()
                } else {
                    format!("row{i}")
                },
            );
        }
        t
    }

    #[test]
    fn first_split_and_root_collapse() {
        // One more than the eleven 20-byte key slots preceding +0x1ee.
        // Deleting the middle key first exercises predecessor replacement.
        for n in [0, 1, 11, 12] {
            let mut t = tree(n);
            let before = (LEAF.load(Relaxed), INTERNAL.load(Relaxed));
            let mut collapsed = None;
            assert_eq!(t.remove(&key(255)), None);
            let mut ids: Vec<_> = (0..n).collect();
            if n == 12 {
                ids.swap(0, 6);
            }
            for i in ids {
                let expected = t[&key(i)].as_ptr();
                let old = t.remove(&key(i)).unwrap();
                assert_eq!(old.as_ptr(), expected);
                assert_eq!(
                    old,
                    if i == 0 {
                        String::new()
                    } else {
                        format!("row{i}")
                    }
                );
                assert_eq!(t.remove(&key(i)), None);
                if INTERNAL.load(Relaxed) > before.1 && collapsed.is_none() {
                    collapsed = Some(t.len());
                }
            }
            let freed = (
                LEAF.load(Relaxed) - before.0,
                INTERNAL.load(Relaxed) - before.1,
            );
            println!("initial={n} freed (leaf, internal)={freed:?} collapse_count={collapsed:?}");
            assert_eq!(freed, if n == 12 { (1, 1) } else { (0, 0) });
            assert_eq!(collapsed, (n == 12).then_some(10));
            assert!(t.is_empty());
        }
    }

    #[test]
    fn mixed_deletes_through_demotion() {
        // Use a flat sorted oracle. Account for the removed allocation as well
        // as each survivor across internal merges and the 32 -> 31 conversion.
        let t = tree(193);
        let mut live: Vec<_> = t.iter().map(|(k, s)| (*k, s.as_ptr(), s.clone())).collect();
        let mut map = Names::Large(t);
        for step in 0..193 {
            let k = key(((step * 73) % 193) as u8);
            let (id, ptr, value) = live.remove(live.binary_search_by_key(&k, |r| r.0).unwrap());
            let old = map.remove(&id).unwrap();
            assert_eq!(old, value);
            assert_eq!(old.as_ptr(), ptr);
            assert_eq!(map.len(), live.len());
            assert_eq!(map.is_large(), live.len() >= 32);
            assert_eq!(map.remove(&id), None);
            for (row, addr, expected) in &live {
                let actual = map.get(row).unwrap();
                assert_eq!(actual.as_ptr(), *addr);
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn absent_rechecks_small_tree() {
        for n in [31, 32, 33] {
            let mut map = Names::Large(tree(n));
            let mut other = key(0);
            other[0] ^= 0x80;
            assert_eq!(map.remove(&other), None);
            assert_eq!(map.is_large(), n >= 32);
            assert_eq!(map.len(), n as usize);
            assert_eq!(map.remove(&key(0)), Some(String::new()));
            assert_eq!(map.is_large(), n > 32);
        }
    }
}
