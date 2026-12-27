//! Layout and callback models for a borrowed iterator. Only compile to objects.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
type Key = [u8; 20];
type Val = [u64; 23];
#[derive(Clone, Copy)]
pub struct Row(Key, f64, u64);
pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(i) => i.next().map(|(k, v)| (k, v)),
            Self::Tree(i) => i.next(),
        }
    }
}
pub struct Rows<I>(I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
#[no_mangle]
pub fn rows(it: Rows<Iter<Key, Val>>, k: &Key, c: &[u64; 2]) -> Vec<Row> {
    // The predicate only exercises the callback ABI. Its body is outside the window.
    let state = (k, c);
    gather(it.filter_map(move |(a, b)| {
        if a == state.0 || b.iter().all(|&v| v == state.1[0]) {
            return None;
        }
        Some(Row(*a, b[1] as f64, b[2]))
    }))
}

use collector::gather;
const _: () = {
    use std::mem::size_of;
    assert!(size_of::<(Key, Val)>() == 208);
    assert!(size_of::<Row>() == 40);
    assert!(size_of::<Rows<Iter<'static, Key, Val>>>() == 72);
};
