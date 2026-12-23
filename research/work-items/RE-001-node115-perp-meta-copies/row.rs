#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Inner {
    Small(VecDeque<(u64, [u64; 4])>),
    Large(BTreeMap<u64, [u64; 4]>),
}
#[repr(C)]
pub struct Row {
    key: u64,
    label: String,
    inner: Inner,
    word: u64,
}
#[unsafe(no_mangle)]
pub fn queue() -> unsafe fn(*mut VecDeque<Row>) {
    std::ptr::drop_in_place::<VecDeque<Row>>
}
#[cfg(slice)]
#[unsafe(no_mangle)]
pub fn tail() -> unsafe fn(*mut [Row]) {
    std::ptr::drop_in_place::<[Row]>
}
#[cfg(item)]
#[unsafe(no_mangle)]
pub fn single() -> unsafe fn(*mut Row) {
    std::ptr::drop_in_place::<Row>
}
#[unsafe(no_mangle)]
pub fn inner() -> unsafe fn(*mut std::collections::btree_map::IntoIter<u64, [u64; 4]>) {
    std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<u64, [u64; 4]>>
}
