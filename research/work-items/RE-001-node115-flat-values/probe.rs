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
type Bytes = [u8; 32];
type Data = (Vec<Bytes>, [u64; 44]);
type Outer = Map<Bytes, Data>;
#[no_mangle]
pub fn collect(a: &Outer) -> Vec<Bytes> {
    a.iter()
        .map(|(_, m)| m)
        .flat_map(|m| m.0.iter().copied())
        .collect()
}
fn main() {
    std::hint::black_box(collect as fn(_) -> _);
}
impl<K, V> std::iter::FusedIterator for Rows<'_, K, V> {}
