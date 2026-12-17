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

impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match &self.0 {
            Rows::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).ok().map(|i| &d[i].1),
            Rows::Large(m) => m.get(key),
        }
    }
}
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

pub type A = L1Map<Address, L1Map<u64, [u64; 11]>>;
pub type B = L1Map<Address, L1Map<u64, [u64; 13]>>;

#[inline(never)]
pub fn all(a: &A, b: &B) -> Vec<(Address, u64)> {
    a.iter()
        .flat_map(|(user, m)| { let user = *user; m.iter().map(move |(k, _)| (user, *k)) })
        .chain(b.iter().flat_map(|(user, m)| { let user = *user; m.iter().map(move |(k, _)| (user, *k)) }))
        .collect()
}
/// Converted row, 120 bytes. Its first word has a spare value, used by the iterator for None.
pub struct View {
    pub head: Option<u64>,
    pub a: u64,
    pub b: u64,
    pub rest: [u64; 11],
}
pub struct Context(pub u64);

macro_rules! convert {
    ($name:ident, $words:literal, $slot:literal) => {
        #[inline(never)]
        pub fn $name(v: &[u64; $words], c: &Context) -> View {
            black_box(v);
            View { head: v[$slot].checked_sub(c.0), a: v[1], b: v[2], rest: black_box([v[3]; 11]) }
        }
    };
}
convert!(view13, 13, 0);
convert!(view11, 11, 4);

#[inline(never)]
pub fn one(a: &A, b: &B, user: &Address, c: &Context) -> Vec<(u64, View)> {
    b.get(user)
        .into_iter()
        .flat_map(|m| m.iter())
        .map(|(k, v)| (*k, view13(v, c)))
        .chain(a.get(user).into_iter().flat_map(|m| m.iter()).map(|(k, v)| (*k, view11(v, c))))
        .collect()
}
fn main() {
    black_box(all as fn(&A, &B) -> Vec<(Address, u64)>);
    black_box(one as fn(&A, &B, &Address, &Context) -> Vec<(u64, View)>);
}
