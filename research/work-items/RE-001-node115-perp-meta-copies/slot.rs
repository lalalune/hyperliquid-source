#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Rows<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(C)]
pub struct Item {
    head: String,
    inner: Rows<u64, [u64; 4]>,
    suffix: u64,
}
pub struct State {
    labels: Vec<(String, u64)>,
    x: u64,
    items: Rows<u64, Item>,
    y: u64,
    last: String,
}
#[unsafe(no_mangle)]
pub fn probe() -> unsafe fn(*mut State) {
    std::ptr::drop_in_place::<State>
}
#[unsafe(no_mangle)]
pub fn offsets() -> [usize; 5] {
    use std::mem::offset_of;
    [
        offset_of!(State, labels),
        offset_of!(State, x),
        offset_of!(State, items),
        offset_of!(State, y),
        offset_of!(State, last),
    ]
}
#[cfg(split)]
#[unsafe(no_mangle)]
pub fn iter_ptr() -> unsafe fn(*mut std::collections::btree_map::IntoIter<u64, Item>) {
    std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<u64, Item>>
}
#[cfg(split)]
#[unsafe(no_mangle)]
pub fn inner_ptr() -> unsafe fn(*mut std::collections::btree_map::IntoIter<u64, [u64; 4]>) {
    std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<u64, [u64; 4]>>
}
