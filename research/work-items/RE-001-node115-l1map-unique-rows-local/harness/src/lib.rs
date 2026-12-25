//! `L1Map::from_unique_rows` for rows of two 20-byte values, with both of its callers in one module.
//! A library on purpose: rustc exports the out-of-line sort of a library crate, and the node calls that sort through the GOT.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
#[allow(dead_code)]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::VecDeque;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

/// Sort the rows, refuse duplicate keys, and pick the ring or the tree by length.
/// Without `inline(never)`: rustc would export such a generic function, and LLVM drops the returned result address only from local functions.
fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    if has_duplicate_keys(&mut rows) {
        return None;
    }
    Some(from_sorted_rows(rows))
}

#[inline]
fn has_duplicate_keys<K: Ord, V>(rows: &mut Vec<(K, V)>) -> bool {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.array_windows().any(|[a, b]| a.0 == b.0)
}

#[inline]
fn from_sorted_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
    if rows.len() > SMALL_CAPACITY_THRESHOLD {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut ring: VecDeque<_> = rows.into();
        ring.shrink_to_fit();
        L1Map::Small(ring)
    }
}

/// The two callers in the node are the `visit_map` and `visit_seq` of the reader of this map (0x150dc30, 0x150df90).
#[inline(never)]
pub fn from_map(rows: Vec<(User, Address)>) -> Result<L1Map<User, Address>, &'static str> {
    from_unique_rows(rows).ok_or("duplicate key")
}
#[inline(never)]
pub fn from_list(rows: &[(User, Address)]) -> Result<L1Map<User, Address>, &'static str> {
    from_unique_rows(rows.iter().rev().copied().collect()).ok_or("duplicate key")
}
pub fn both(rows: Vec<(User, Address)>) -> [bool; 2] {
    let list = from_list(&rows);
    [from_map(rows).is_ok(), list.is_ok()]
}
