// MIT. Independent range reconstruction from #115 instructions; standard library types.
use std::{cmp::Reverse, collections::{BTreeMap, VecDeque, btree_map, vec_deque}, ops::{Bound, RangeBounds}};
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key { pub priority: Reverse<u32>, pub oid: u64 }
pub enum Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Range<'a, K, V> { Empty, Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Range<'a, K, V>) }
impl<K: Ord, V> Map<K, V> {
    pub fn range<R: RangeBounds<K>>(&self, bounds: R) -> Range<'_, K, V> {
        let empty = match (bounds.start_bound(), bounds.end_bound()) {
            (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
            (Bound::Included(s), Bound::Included(e)) => s > e,
            (Bound::Included(s), Bound::Excluded(e)) => s > e,
            (Bound::Excluded(s), Bound::Included(e)) => s > e,
            _ => false,
        };
        if empty { return Range::Empty; }
        match self {
            Map::Small(rows) => {
                let start = match bounds.start_bound() {
                    Bound::Included(k) => rows.partition_point(|(r, _)| r < k),
                    Bound::Excluded(k) => rows.partition_point(|(r, _)| r <= k),
                    Bound::Unbounded => 0,
                };
                let end = match bounds.end_bound() {
                    Bound::Included(k) => rows.partition_point(|(r, _)| r <= k),
                    Bound::Excluded(k) => rows.partition_point(|(r, _)| r < k),
                    Bound::Unbounded => rows.len(),
                };
                if end < start { return Range::Empty; }
                Range::Small(rows.range(start..end))
            }
            Map::Large(tree) => Range::Large(tree.range(bounds)),
        }
    }
}
#[unsafe(no_mangle)]
pub fn priority_range<'a>(map: &'a Map<Key, usize>, bounds: (Bound<Key>, Bound<Key>)) -> Range<'a, Key, usize> { map.range(bounds) }
