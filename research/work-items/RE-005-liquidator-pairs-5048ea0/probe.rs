//! Pretty JSON serialization of address and sorted u32-set pairs.
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(<&mut serde_json::Serializer<&mut Vec<u8>,serde_json::ser::PrettyFormatter> as Serializer>::collect_seq::<&std::collections::BTreeSet<u32>> as fn(_,_) -> _);
    black_box(
        raw::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
            as fn(_, _, _) -> _,
    );
    black_box(words as fn(&mut _, _));
    black_box(pairs as fn(&mut _, _) -> _);
}
fn words(v: &mut Vec<u64>, size: usize) {
    v.reserve(size)
}
use serde::{Serialize, Serializer};
struct Address([u8; 20]);
#[inline(never)]
fn raw<S: Serializer>(out: &mut [u8], v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    node115_alt_trading_action_serialize::hex::serialize_raw(out, v, s)
}
impl Serialize for Address {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let v = &self.0;
        raw(&mut [0; 42], v, s)
    }
}
struct Set(std::collections::BTreeSet<u32>);
impl Serialize for Set {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0)
    }
}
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
    s: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
    rows: PairIter<'a, Address, Set>,
) -> serde_json::Result<()> {
    serde::Serializer::collect_seq(s, rows)
}
