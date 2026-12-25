//! Independent model of node #115 code: vectors collected from the per-user maps of the DEX registry.
//! Only the machine code is compared; names and element types are descriptive.
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// A map that is a sorted ring while it is small.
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
        Iter(match &self.0 {
            Rows::Small(d) => Inner::Small(d.iter()),
            Rows::Large(m) => Inner::Large(m.iter()),
        })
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
impl<K, V> std::iter::FusedIterator for Iter<'_, K, V> {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);
pub type A = L1Map<Address, L1Map<u64, [u64; 11]>>;
pub type B = L1Map<Address, L1Map<u64, [u64; 13]>>;
/// Row of 176 bytes; the tenth word decides whether its key is listed.
pub type Listed = L1Map<u64, [u64; 22]>;

#[inline(never)]
pub fn listed(rows: &Listed) -> Vec<u64> {
    rows.iter().filter(|(_, v)| v[9] != 0).map(|(k, _)| *k).collect()
}
macro_rules! chain {
    ($a:ident, $b:ident, $t:expr) => {
        $a.iter()
            .flat_map(|(user, m)| { let user = *user; m.iter().map(move |(k, _)| $t(user, *k)) })
            .chain($b.iter().flat_map(|(user, m)| { let user = *user; m.iter().map(move |(k, _)| $t(user, *k)) }))
    };
}
#[derive(Clone, Copy)]
pub struct Row { pub user: Address, pub id: u64 }
#[derive(Clone, Copy)]
pub struct RowC<T> { pub user: Address, pub id: T }
#[inline(never)]
pub fn all(a: &A, b: &B) -> Vec<(Address, u64)> { chain!(a, b, |u, k| (u, k)).collect() }
#[inline(never)]
pub fn rows(a: &A, b: &B) -> Vec<Row> { chain!(a, b, |user, id| Row { user, id }).collect() }
#[inline(never)]
pub fn rowsc(a: &A, b: &B) -> Vec<RowC<u64>> { chain!(a, b, |user, id| RowC { user, id }).collect() }
#[inline(never)]
pub fn mapped(a: &A, b: &B) -> Vec<Row> { chain!(a, b, |u, k| (u, k)).map(|(user, id)| Row { user, id }).collect() }
#[inline(never)]
pub fn pushed(a: &A, b: &B) -> Vec<(Address, u64)> { let mut v: Vec<(Address, u64)> = chain!(a, b, |u, k| (u, k)).collect(); v.push((Address([1; 20]), 3)); v }
#[inline(never)]
pub fn sorted(a: &A, b: &B) -> Vec<(Address, u64)> { let mut v: Vec<(u64, Address)> = chain!(a, b, |u, k| (k, u)).collect(); v.dedup(); v.into_iter().map(|(a, b)| (b, a)).collect() }

fn main() {
    black_box(listed as fn(&Listed) -> Vec<u64>);
    black_box(all as fn(&A, &B) -> Vec<(Address, u64)>);
    black_box(rows as fn(&A, &B) -> Vec<Row>);
    black_box(rowsc as fn(&A, &B) -> Vec<RowC<u64>>);
    black_box(mapped as fn(&A, &B) -> Vec<Row>);
    black_box(pushed as fn(&A, &B) -> Vec<(Address, u64)>);
    black_box(sorted as fn(&A, &B) -> Vec<(Address, u64)>);
}
