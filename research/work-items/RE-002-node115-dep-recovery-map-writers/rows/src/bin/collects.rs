//! Collections of map keys.
use indexmap::IndexMap;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Map whose tree is walked by an out-of-line step, as the node calls it.
pub enum Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Rows<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
#[inline(never)] fn tree_next<'a, K, V>(i: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { i.next() }
impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> { match self { Self::Small(i) => i.next().map(|(k, v)| (k, v)), Self::Large(i) => tree_next(i) } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Self::Small(i) => i.size_hint(), Self::Large(i) => i.size_hint() } }
}
impl<K, V> Map<K, V> { pub fn iter(&self) -> Rows<'_, K, V> { match self { Self::Small(d) => Rows::Small(d.iter()), Self::Large(m) => Rows::Large(m.iter()) } } }
/// Ids of an index map with 0x90-byte values.
#[inline(never)] fn ids(m: &IndexMap<u64, [u64; 18]>) -> Vec<u64> { m.keys().copied().collect() }
/// The first ten keys of a map with 0x60-byte rows.
#[inline(never)] fn first(m: &Map<[u8; 20], [u64; 9]>) -> usize { let v: Vec<&[u8; 20]> = m.iter().take(10).map(|(k, _)| k).collect(); black_box(v).len() }
fn main() { black_box((ids as fn(&_) -> _, first as fn(&_) -> _)); }
