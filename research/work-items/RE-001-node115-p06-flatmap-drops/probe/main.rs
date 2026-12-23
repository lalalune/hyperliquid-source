// MIT. Probe for RE-001-node115-p06-flatmap-drops; compiled by build.sh, never run.
// Drop glue of three FlatMap iterators whose map closures are zero-sized. The element and key types are
// layout-equivalent stand-ins; the node type names are not known.
#![allow(non_camel_case_types, dead_code)]
extern crate dep;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
pub fn keep<T>() {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}
pub fn keep_of<T>(_: &T) {
    keep::<T>()
}
// The by-value iterator of the node hybrid map (base/src/l1_map), as in RE-010-i3912-l1map-iterator-drops.
pub enum L1It<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for L1It<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(i) => i.next(),
            Self::Large(i) => i.next(),
        }
    }
}
// 0x3d8d210: 0x148-byte elements that own droppable data at +0x10.
#[repr(C)]
pub struct Row328([u64; 2], BTreeMap<u64, String>, [u64; 35]);
pub fn rows(m: L1It<[u8; 12], Vec<Row328>>) -> impl Iterator<Item = Row328> {
    m.flat_map(|(_, v)| v)
}
// 0x3d8d720: 20-byte keys, values of 48-byte Copy rows.
pub fn plain(m: L1It<[u8; 20], Vec<[u64; 6]>>) -> impl Iterator<Item = [u64; 6]> {
    m.flat_map(|(_, v)| v)
}
// 0x3d8e4e0: 80-byte items, each with a Vec of 72-byte Copy rows first.
#[repr(C)]
pub struct Item80(Vec<[u64; 9]>, [u64; 7]);
pub fn items(v: Vec<Item80>) -> impl Iterator<Item = [u64; 9]> {
    v.into_iter().flat_map(|e| e.0)
}
fn main() {
    keep_of(&rows(L1It::Small(VecDeque::new().into_iter())));
    keep_of(&plain(L1It::Small(VecDeque::new().into_iter())));
    keep_of(&items(Vec::new()));
}
