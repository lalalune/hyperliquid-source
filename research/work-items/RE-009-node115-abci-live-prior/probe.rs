// Allocator boundary from RE-009-node115-abci-program-label/probe.rs (MIT).
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { _rjem_malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::hint::black_box;
type Key = [u8; 32];
type Votes = L1Map<Key, [u64; 8]>;
#[repr(C)]
pub struct Entry {
    votes: Votes,
    extra: [u64; 5],
}
#[repr(C)]
pub struct Tracker {
    prefix: [u64; 3],
    rows: L1Map<u64, Entry>,
}
#[inline(never)]
pub fn lookup(t: &Tracker, h: u64, k: Key) -> Option<Vec<Key>> {
    let v = &t.rows.get(&h)?.votes;
    if v.is_empty() || (v.len() == 1 && v.contains_key(&k)) {
        return None;
    }
    Some(v.items().map(|(key, _)| key).copied().collect())
}
// Keep an independent use of tree membership for ThinLTO.
#[unsafe(no_mangle)]
pub fn expose() {
    black_box(step as *const ());
    black_box(reserve as *const ());
    black_box(has_vote as *const ());
    black_box(lookup as *const ());
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, k: &K) -> bool {
        match self {
            Self::Small(r) => r.binary_search_by(|(key, _)| key.cmp(k)).is_ok(),
            Self::Large(t) => t.contains_key(k),
        }
    }
}

#[inline(never)]
fn has_vote(v: &std::collections::BTreeMap<Key, [u64; 8]>, k: &Key) -> bool {
    v.contains_key(k)
}

struct Items<'a, K, V>(l1_map::Iter<'a, K, V>);
impl<'a, K, V> Iterator for Items<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}
impl<K, V> L1Map<K, V> {
    fn items(&self) -> Items<'_, K, V> {
        let inner = match self {
            Self::Small(r) => l1_map::Iter::Small(r.iter()),
            Self::Large(t) => l1_map::Iter::Large(t.iter()),
        };
        Items(inner)
    }
}
// Preserve the tree and reserve calls as in RE-009-abci-replay-digest-keys.
#[inline(never)]
fn step<'a>(
    it: &mut std::collections::btree_map::Iter<'a, Key, [u64; 8]>,
) -> Option<(&'a Key, &'a [u64; 8])> {
    it.next()
}
#[inline(never)]
fn reserve(buf: &mut Vec<Key>, n: usize) {
    buf.reserve(n)
}

const _: () = {
    assert!(size_of::<Entry>() == 72);
    assert!(size_of::<(u64, Entry)>() == 80);
    assert!(size_of::<(Key, [u64; 8])>() == 96);
    assert!(size_of::<Items<Key, [u64; 8]>>() == 72);
};

#[cfg(test)]
mod controls {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn count_and_membership() {
        let mut key = [0; 32];
        key[31] = 1;
        for tree in [false, true] {
            let mut t = Tracker {
                prefix: [0; 3],
                rows: if tree {
                    L1Map::Large(BTreeMap::new())
                } else {
                    L1Map::new()
                },
            };
            let votes = if tree {
                Votes::Large(BTreeMap::new())
            } else {
                Votes::new()
            };
            t.rows.insert(
                u64::MAX,
                Entry {
                    votes,
                    extra: [0; 5],
                },
            );
            assert_eq!(lookup(&t, u64::MAX, key), None);
            t.rows.get_mut(&u64::MAX).unwrap().votes.insert(key, [0; 8]);
            assert_eq!(lookup(&t, 0, [0; 32]), None);
            assert_eq!(lookup(&t, u64::MAX, key), None);
            assert_eq!(lookup(&t, u64::MAX, [0; 32]), Some(vec![key]));
            t.rows
                .get_mut(&u64::MAX)
                .unwrap()
                .votes
                .insert([0; 32], [1; 8]);
            assert_eq!(lookup(&t, u64::MAX, key), Some(vec![[0; 32], key]));
        }
    }
}
