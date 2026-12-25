//! Independent clean-room source for the node #115 function that collects selected, cloned records into a small-or-large
//! ordered map. Names are inferred. MIT.
#![allow(dead_code)]

#[cfg(not(test))]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};

#[cfg(not(test))]
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[cfg(not(test))]
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

#[cfg(not(test))]
struct Jemalloc;

#[cfg(not(test))]
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });

        Self::from_sorted(vec)
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    fn from_sorted(sorted: Vec<(K, V)>) -> Self {
        if sorted.len() > 64 {
            Self::Large(sorted.into_iter().collect())
        } else {
            let mut d = VecDeque::from(sorted);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

#[repr(C)]
#[derive(Clone)]
pub struct Record { pub head: [u64; 10], pub name: String, pub tail: [u64; 3] }
#[repr(C)]
pub struct Source { pub tag: u32, pub record: Record, pub extra: u64 }

pub enum Rows<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(iter) => iter.next().map(|(k, v)| (k, v)),
            Self::Tree(iter) => iter.next(),
        }
    }
}

type Src<'a> = Rows<'a, u64, Source>;
#[inline(always)]
fn select<'a>(rows: Src<'a>, tag: &'a u32) -> impl Iterator<Item = (u64, Record)> + 'a {
    rows.filter_map(move |(key, src)| (src.tag == *tag).then(|| (*key, src.record.clone())))
}
#[unsafe(no_mangle)]
pub fn project(rows: Src<'_>, tag: &u32) -> L1Map<u64, Record> { select(rows, tag).collect() }
// Extra users: they keep the shared helpers out of line.
#[unsafe(no_mangle)]
pub fn listed(rows: Src<'_>, tag: &u32) -> Vec<(u64, Record)> { select(rows, tag).collect() }
#[unsafe(no_mangle)]
pub fn other(rows: Vec<(u64, Record)>) -> L1Map<u64, Record> { rows.into_iter().rev().collect() }
#[unsafe(no_mangle)]
pub fn dropped(a: VecDeque<(u64, Record)>, b: Vec<(u64, Record)>) { drop(a); drop(b) }
#[unsafe(no_mangle)]
pub fn trimmed(d: &mut VecDeque<(u64, Record)>, n: usize) { d.shrink_to(n) }

#[cfg(test)]
mod tests {
    use super::*;

    fn source(tag: u32, mark: u64) -> Source {
        Source { tag, record: Record { head: [mark; 10], name: format!("r{mark}"), tail: [mark; 3] }, extra: 0 }
    }
    fn flat(m: L1Map<u64, Record>) -> (bool, Vec<(u64, u64, String)>) {
        match m {
            L1Map::Small(d) => (true, d.into_iter().map(|(k, r)| (k, r.head[0], r.name)).collect()),
            L1Map::Large(t) => (false, t.into_iter().map(|(k, r)| (k, r.head[0], r.name)).collect()),
        }
    }

    #[test]
    fn only_rows_with_the_tag_are_kept_in_key_order() {
        let ring: VecDeque<(u64, Source)> = [(5, 1, 50), (2, 7, 20), (9, 1, 90), (1, 1, 10)].map(|(k, t, m)| (k, source(t, m))).into();
        let want = vec![(1, 10, "r10".to_string()), (5, 50, "r50".to_string()), (9, 90, "r90".to_string())];
        assert_eq!(flat(project(Rows::Ring(ring.iter()), &1)), (true, want.clone()));
        let tree: BTreeMap<u64, Source> = ring.into_iter().collect();
        assert_eq!(flat(project(Rows::Tree(tree.iter()), &1)), (true, want));
        assert_eq!(flat(project(Rows::Tree(tree.iter()), &3)), (true, vec![]));
    }

    #[test]
    fn the_last_of_equal_keys_wins() {
        let ring: VecDeque<(u64, Source)> = [(4, 1), (3, 2), (4, 3), (4, 5)].map(|(k, m)| (k, source(0, m))).into();
        let (_, rows) = flat(project(Rows::Ring(ring.iter()), &0));
        assert_eq!(rows.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(), [(3, 2), (4, 5)]);
    }

    #[test]
    fn more_than_64_rows_become_a_tree() {
        for n in [63, 64, 65, 200] {
            let ring: VecDeque<(u64, Source)> = (0..n).rev().map(|k| (k, source(0, k))).collect();
            let (small, rows) = flat(project(Rows::Ring(ring.iter()), &0));
            assert_eq!(small, n <= 64);
            assert!(rows.iter().map(|r| r.0).eq(0..n));
        }
    }
}
