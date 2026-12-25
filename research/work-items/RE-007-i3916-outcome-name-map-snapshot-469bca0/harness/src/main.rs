#![forbid(unsafe_code)]
#![deny(warnings)]
//! Clean-room MIT reconstruction of Node #115 `risk` (#3916) complete `.eh_frame` FDE
//! `0x469bca0..0x469be20` (384 B): clones a named entry's `String` label and collects
//! `(u64, u8)` summary pairs from its `L1Map<u64, ([u64; 3], u8)>` (ring-or-tree map)
//! via the shared `Vec<(u64, u8)>::from_iter` collector (`0x3d6e6b0`).

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box as b;

/// Ring-or-tree map matching Node #115's `L1Map<K, V>` discriminant niche layout
/// (`Ring` first -> `VecDeque` capacity niche `0x8000_0000_0000_0000` selects `Tree`).
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// Borrowing iterator over `L1Map<K, V>`.
pub enum L1MapRefIter<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for L1MapRefIter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            L1MapRefIter::Tree(i) => i.next(),
            L1MapRefIter::Ring(i) => i.next().map(|(k, v)| (k, v)),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            L1MapRefIter::Tree(i) => i.size_hint(),
            L1MapRefIter::Ring(i) => i.size_hint(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapRefIter<'_, K, V> {
        match self {
            L1Map::Ring(r) => L1MapRefIter::Ring(r.iter()),
            L1Map::Tree(t) => L1MapRefIter::Tree(t.iter()),
        }
    }
}

/// 56-byte (`0x38 B`) named map row (`String` at `+0x00`, `L1Map` at `+0x18`).
pub struct NamedMapRow {
    pub name: String,
    pub entries: L1Map<u64, ([u64; 3], u8)>,
}

/// 48-byte (`0x30 B`) snapshot output (`String` at `+0x00`, `Vec<(u64, u8)>` at `+0x18`).
#[derive(Debug, PartialEq, Eq)]
pub struct NamedMapSnapshot {
    pub name: String,
    pub items: Vec<(u64, u8)>,
}

#[inline(always)]
fn collect_summary_pairs(map: &L1Map<u64, ([u64; 3], u8)>) -> Vec<(u64, u8)> {
    map.iter().map(|(k, v)| (*k, v.1)).collect()
}

/// Target: Node #115 `0x469bca0..0x469be20` (384 B).
#[inline(never)]
pub fn snapshot_named_map(row: &NamedMapRow) -> NamedMapSnapshot {
    NamedMapSnapshot {
        name: row.name.clone(),
        items: collect_summary_pairs(&row.entries),
    }
}

// Keep the shared `Vec<(u64, u8)>::from_iter` monomorphization (0x3d6e6b0) out-of-line,
// mirroring the multiple call sites in `hl-node` #115.
#[inline(never)]
pub fn peer_collect_a(m: &L1Map<u64, ([u64; 3], u8)>) -> Vec<(u64, u8)> {
    b(2u8);
    collect_summary_pairs(m)
}

#[inline(never)]
pub fn peer_collect_b(m: &L1Map<u64, ([u64; 3], u8)>) -> Vec<(u64, u8)> {
    b(3u8);
    collect_summary_pairs(m)
}

#[inline(never)]
pub fn peer_collect_c(m: &L1Map<u64, ([u64; 3], u8)>) -> Vec<(u64, u8)> {
    b(4u8);
    collect_summary_pairs(m)
}

fn main() {
    b(snapshot_named_map as fn(&NamedMapRow) -> NamedMapSnapshot);
    b(peer_collect_a as fn(&L1Map<u64, ([u64; 3], u8)>) -> Vec<(u64, u8)>);
    b(peer_collect_b as fn(&L1Map<u64, ([u64; 3], u8)>) -> Vec<(u64, u8)>);
    b(peer_collect_c as fn(&L1Map<u64, ([u64; 3], u8)>) -> Vec<(u64, u8)>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_node115_offsets() {
        assert_eq!(std::mem::size_of::<NamedMapRow>(), 0x38);
        assert_eq!(std::mem::size_of::<NamedMapSnapshot>(), 0x30);
        assert_eq!(std::mem::size_of::<(u64, ([u64; 3], u8))>(), 0x28);
        assert_eq!(std::mem::size_of::<L1MapRefIter<'_, u64, ([u64; 3], u8)>>(), 0x48);
    }

    #[test]
    fn empty_name_and_empty_ring_snapshot() {
        let row = NamedMapRow {
            name: String::new(),
            entries: L1Map::Ring(VecDeque::new()),
        };
        let snap = snapshot_named_map(&row);
        assert_eq!(snap.name, "");
        assert!(snap.items.is_empty());
    }

    #[test]
    fn wrapped_ring_preserves_order_and_extracts_tag_byte() {
        let mut dq = VecDeque::with_capacity(4);
        dq.push_back((1, ([0, 0, 0], 10)));
        dq.push_back((2, ([1, 2, 3], 20)));
        dq.pop_front();
        dq.push_back((3, ([4, 5, 6], 30)));
        dq.push_back((4, ([7, 8, 9], 40)));
        dq.push_back((5, ([10, 11, 12], 50)));
        let row = NamedMapRow {
            name: "outcome-ring".to_string(),
            entries: L1Map::Ring(dq),
        };
        let snap = snapshot_named_map(&row);
        assert_eq!(snap.name, "outcome-ring");
        assert_eq!(snap.items, vec![(2, 20), (3, 30), (4, 40), (5, 50)]);
    }

    #[test]
    fn tree_snapshot_extracts_sorted_pairs_and_clones_name() {
        let mut tree = BTreeMap::new();
        tree.insert(99, ([1, 2, 3], 7));
        tree.insert(10, ([4, 5, 6], 2));
        tree.insert(42, ([7, 8, 9], 255));
        let row = NamedMapRow {
            name: "outcome-tree".to_string(),
            entries: L1Map::Tree(tree),
        };
        let snap = snapshot_named_map(&row);
        assert_eq!(snap.name, "outcome-tree");
        assert_eq!(snap.items, vec![(10, 2), (42, 255), (99, 7)]);
    }
}
