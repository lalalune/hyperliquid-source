//! Compact keyword-to-value sequence in the locked RE-010 harness.
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(words as fn(&mut _, _));
    black_box(pairs as fn(&mut _, _) -> _);
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
use node115_alt_trading_action_serialize::types::Text;
mod cursor {
    use std::collections::{btree_map, vec_deque};
    pub enum PairIter<'a, K, V> {
        Deque(vec_deque::Iter<'a, (K, V)>),
        Tree(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for PairIter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                PairIter::Tree(it) => it.next(),
                PairIter::Deque(it) => it.next().map(|(k, v)| (k, v)),
            }
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                PairIter::Deque(it) => it.size_hint(),
                PairIter::Tree(it) => it.size_hint(),
            }
        }
    }
}
use cursor::PairIter;
#[inline(never)]
fn pairs<'a>(
    s: &mut serde_json::Serializer<&mut Vec<u8>, Bare>,
    rows: PairIter<'a, Text, Text>,
) -> serde_json::Result<()> {
    serde::Serializer::collect_seq(s, rows)
}

struct Bare;
impl serde_json::ser::Formatter for Bare {}
