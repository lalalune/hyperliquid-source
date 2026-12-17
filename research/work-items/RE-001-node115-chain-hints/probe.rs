use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Rows<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<K, V> Map<K, V> {
    fn iter(&self) -> Rows<'_, K, V> {
        match self {
            Self::Small(i) => Rows::Small(i.iter()),
            Self::Large(i) => Rows::Large(i.iter()),
        }
    }
}
impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next().map(|(k, v)| (k, v)),
            Self::Large(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(i) => i.size_hint(),
            Self::Large(i) => i.size_hint(),
        }
    }
}
type Inner<const N: usize> = Map<u64, [u64; N]>;
type Outer<const N: usize> = Map<[u64; 3], Inner<N>>;
#[no_mangle]
pub fn first(a: &Outer<11>, b: &Outer<13>) -> Vec<([u64; 3], u64)> {
    a.iter()
        .flat_map(|(&key, m)| m.iter().map(move |(&k, _)| (key, k)))
        .chain(
            b.iter()
                .flat_map(|(&key, m)| m.iter().map(move |(&k, _)| (key, k))),
        )
        .collect()
}
#[no_mangle]
pub fn second(a: Option<&Inner<13>>, b: Option<&Inner<11>>, x: u64, y: u64) -> Vec<(u64, u64)> {
    a.into_iter()
        .flat_map(Map::iter)
        .map(move |(&k, _)| (x, k))
        .chain(b.into_iter().flat_map(Map::iter).map(move |(&k, _)| (y, k)))
        .collect()
}
type Row = (String, [u64; 18]);
type Input = [u64; 36];
type Convert = fn(&Input, &[u8; 20]) -> Vec<Row>;
#[no_mangle]
pub fn take(a: &[Input], b: &[Input], x: &[u8; 20], convert: Convert, k: usize) -> Vec<Row> {
    a.iter()
        .flat_map(move |r| convert(r, x))
        .chain(b.iter().flat_map(move |r| convert(r, x)))
        .take(k)
        .collect()
}
fn main() {
    std::hint::black_box(take as fn(_, _, _, _, _) -> _);
    std::hint::black_box(first as fn(_, _) -> _);
    std::hint::black_box(second as fn(_, _, _, _) -> _);
}
