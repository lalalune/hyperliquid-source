use std::collections::{btree_map, vec_deque, BTreeSet};
type Key = [u8; 32];
#[derive(Clone)]
pub enum Members<'a> {
    Tree(btree_map::Iter<'a, Key, ()>),
    Flat(vec_deque::Iter<'a, (Key, ())>),
}
impl<'a> Iterator for Members<'a> {
    type Item = &'a Key;
    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(it) => it.next().map(|(k, _)| k),
            Self::Flat(it) => it.next().map(|(k, _)| k),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Tree(it) => it.size_hint(),
            Self::Flat(it) => it.size_hint(),
        }
    }
}
#[inline(never)]
pub fn keys(m: &Members<'_>) -> BTreeSet<Key> {
    m.clone().copied().collect()
}
