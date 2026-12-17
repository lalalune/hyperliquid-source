#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// The target calls through slot +0x20. These carriers constrain only the
// layout and calling convention. The table and callbacks are never created.
#[repr(C)]
struct Table<T> {
    reserved: [u64; 4],
    release: fn(&mut T, u64, u64),
}
#[repr(C)]
struct Key {
    table: &'static Table<[u64; 2]>,
    a: u64,
    b: u64,
    tail: [u64; 2],
}
impl Drop for Key {
    #[inline]
    fn drop(&mut self) {
        (self.table.release)(&mut self.tail, self.a, self.b)
    }
}
#[repr(C)]
struct Value {
    tag: u64,
    reserved: u64,
    table: &'static Table<u64>,
    a: u64,
    b: u64,
    tail: u64,
}
impl Drop for Value {
    #[inline]
    fn drop(&mut self) {
        if self.tag == 0 {
            (self.table.release)(&mut self.tail, self.a, self.b)
        }
    }
}
const _: () = {
    assert!(size_of::<Key>() == 40 && size_of::<Value>() == 48);
    assert!(std::mem::offset_of!(Table<u64>, release) == 32);
    assert!(std::mem::offset_of!(Key, tail) == 24);
    assert!(std::mem::offset_of!(Value, table) == 16);
    assert!(std::mem::offset_of!(Value, tail) == 40);
    assert!(std::mem::offset_of!(([u8; 20], L1Map<Key, Value>), 1) == 24);
};

// Retain both the unshifted and the 24-byte-displaced forms of drop glue.
fn keep<K, V>() {
    black_box(drop_in_place::<L1Map<K, V>> as *const ());
    black_box(drop_in_place::<([u8; 20], L1Map<K, V>)> as *const ());
    black_box(<IntoIter<K, V> as Iterator>::next as *const ());
}
fn main() {
    // The actual vacant path emits the standalone callback map drop.
    // Taking its address separately outlined the tuple body as a jump.
    black_box(l1_map::VacantEntry::<[u8; 20], L1Map<Key, Value>>::insert_entry as *const ());
    keep::<u64, [u64; 11]>();
    keep::<[u8; 20], u64>();
    keep::<u64, [u64; 13]>();
    keep::<[u8; 20], [u64; 3]>();
    keep::<u64, u64>();
    black_box(drop_in_place::<([u8; 20], L1Map<Key, Value>)> as *const ());
    black_box(<IntoIter<Key, Value> as Iterator>::next as *const ());
    black_box(drop_in_place::<[(Key, Value)]> as *const ());
    black_box(drop_in_place::<IntoIter<Key, Value>> as *const ());
    black_box(drop_in_place::<std::collections::BTreeMap<Key, Value>> as *const ());
}
