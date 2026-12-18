// Allocator boundary from RE-009-node115-abci-program-label/probe.rs (MIT).
#![allow(dead_code)]
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn _rjem_realloc(p: *mut u8, n: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, n: usize, f: i32) -> *mut u8;
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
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
            f => unsafe { _rjem_mallocx(l.size(), f) },
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let f = if l.align() <= 16 && l.align() <= n {
            0
        } else {
            l.align().trailing_zeros() as i32
        };
        if f == 0 {
            unsafe { _rjem_realloc(p, n) }
        } else {
            unsafe { _rjem_rallocx(p, n, f) }
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;

use std::collections::{btree_map, vec_deque};
#[cfg(not(digest))]
type Row = [u64; 9];
#[cfg(not(digest))]
type Key = u64;
#[cfg(digest)]
type Row = [u64; 8];
#[cfg(digest)]
type Key = [u8; 32];
pub enum Rows<'a> {
    Ring(vec_deque::Iter<'a, (Key, Row)>),
    Tree(btree_map::Iter<'a, Key, Row>),
}
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Key, &'a Row);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => t.next(),
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(t) => t.size_hint(),
            Self::Ring(r) => r.size_hint(),
        }
    }
}
#[cfg(digest)]
#[unsafe(no_mangle)]
pub fn collect_digests(h: Rows<'_>) -> Vec<Key> {
    h.map(|(k, _)| k).copied().collect()
}
#[cfg(not(digest))]
#[unsafe(no_mangle)]
pub fn collect_heights(h: Rows<'_>, n: usize) -> Vec<&u64> {
    h.map(|(k, _)| k).take(n).collect()
}
#[inline(never)]
fn step<'a>(it: &mut btree_map::Iter<'a, Key, Row>) -> Option<(&'a Key, &'a Row)> {
    it.next()
}
#[cfg(digest)]
#[inline(never)]
fn reserve(v: &mut Vec<Key>, n: usize) {
    v.reserve(n)
}
#[cfg(not(digest))]
#[inline(never)]
fn reserve(v: &mut Vec<&u64>, n: usize) {
    v.reserve(n)
}
#[unsafe(no_mangle)]
pub fn expose() {
    std::hint::black_box((step as *const (), reserve as *const ()));
}

#[cfg(all(test, not(digest)))]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn taken_keys_are_borrowed() {
        for len in [0, 1, 9, 10, 11, 26] {
            let mut q = VecDeque::with_capacity(26);
            for _ in 0..22 {
                q.push_back((0, [0; 9]));
            }
            for i in 0..len {
                if i < 22 {
                    q.pop_front();
                }
                q.push_back((u64::MAX - len + i, [i; 9]));
            }
            for _ in len..22 {
                q.pop_front();
            }
            assert_eq!(q.len(), len as usize);
            if len > 9 {
                assert!(!q.as_slices().1.is_empty());
            }
            let tree: BTreeMap<_, _> = q.iter().copied().collect();
            for n in [0, 1, 9, 10, 11, usize::MAX] {
                let count = n.min(len as usize);
                for (source, expected) in [
                    (
                        Rows::Ring(q.iter()),
                        q.iter().map(|r| &r.0).collect::<Vec<_>>(),
                    ),
                    (Rows::Tree(tree.iter()), tree.keys().collect::<Vec<_>>()),
                ] {
                    let keys = collect_heights(source, n);
                    assert_eq!(keys.len(), count);
                    for (k, original) in keys.into_iter().zip(expected) {
                        assert!(std::ptr::eq(k, original));
                    }
                }
            }
        }
    }
}
