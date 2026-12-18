//! State row storage, adapted from MIT RE-008-node115-heartbeat-order/src/main.rs.
use order::{order_by_key, Class as Value, Key, Row};
use std::collections::{BTreeMap, VecDeque};
pub enum ResultMap {
    Ring(VecDeque<Row>),
    Tree(BTreeMap<Key, Value>),
}

type Input = [u64; 13];
pub enum Iter<'a> {
    Tree(std::collections::btree_map::Iter<'a, Key, Input>),
    Ring(std::collections::vec_deque::Iter<'a, (Key, Input)>),
}
impl<'a> Iterator for Iter<'a> {
    type Item = (&'a Key, &'a Input);
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(it) => it.size_hint(),
            Self::Ring(it) => it.size_hint(),
        }
    }
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
}
const _: () = {
    assert!(size_of::<Row>() == 80);
    assert!(size_of::<Iter>() == 72);
    assert!(size_of::<(Key, Input)>() == 128);
};
// Projection is unresolved. The scalar reference witnesses one pointer slot.
extern "Rust" {
    fn project(value: &Input, time: &[u32; 3], context: &u64) -> Value;
}
mod sort {
    use super::*;
    #[inline(never)]
    pub fn normalize(it: impl Iterator<Item = Row>) -> ResultMap {
        let mut v: Vec<Row> = it.collect();
        order_by_key(&mut v);
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                #[cfg(not(keep_first))]
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        from_sorted_unique(v)
    }
    #[inline]
    fn from_sorted_unique(v: Vec<Row>) -> ResultMap {
        let limit = if cfg!(lower) { 63 } else { 64 };
        if v.len() > limit {
            ResultMap::Tree(v.into_iter().collect())
        } else {
            let mut q = VecDeque::from(v);
            q.shrink_to_fit();
            ResultMap::Ring(q)
        }
    }
}
use sort::normalize;
#[inline(never)]
pub fn query(it: Iter<'_>, time: &[u32; 3], context: &u64) -> ResultMap {
    normalize(it.map(move |(k, v)| (*k, unsafe { project(v, time, context) })))
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(query as *const ());
}
