use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum Rows<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct L1Map<K, V>(Rows<K, V>);

enum Inner<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
pub struct Iter<'a, K, V>(Inner<'a, K, V>);

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        let inner = match &self.0 {
            Rows::Small(d) => Inner::Small(d.iter()),
            Rows::Large(m) => Inner::Large(m.iter()),
        };
        Iter(inner)
    }
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Inner::Small(i) => i.next().map(|(k, v)| (k, v)),
            Inner::Large(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Inner::Small(i) => i.size_hint(),
            Inner::Large(i) => i.size_hint(),
        }
    }
}

impl<'a, K, V> std::iter::FusedIterator for Iter<'a, K, V> {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);

/// Users to rows of 0x58 bytes; the filter reads the word at +0x10.
pub type A = L1Map<Address, L1Map<u64, [u64; 11]>>;
#[inline(never)]
pub fn matching(a: &A, t: &u64) -> Vec<(Address, u64)> {
    a.iter()
        .flat_map(move |(user, m)| { let user = *user; m.iter().filter(move |(_, v)| v[2] == *t).map(move |(k, _)| (user, *k)) })
        .collect()
}
fn main() {
    black_box(matching as fn(&A, &u64) -> Vec<(Address, u64)>);
}
