// Callback carriers adapted from RE-002-node115-l1map-nested-drops/probe.rs (MIT).
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::{
    collections::{BTreeMap, VecDeque, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
    vec,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Choice<K, V> {
    Tree(BTreeMap<K, V>),
    Small(VecDeque<(K, V)>),
}
type User = [u8; 20];
type X = [u64; 11];
type A = (User, Choice<u64, X>);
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
type B = (User, Choice<Key, Value>);
const _: () = {
    assert!(size_of::<A>() == 56 && size_of::<B>() == 56);
    assert!(std::mem::offset_of!(B, 1) == 24 && std::mem::offset_of!(A, 1) == 24);
    assert!(size_of::<(Key, Value)>() == 88 && size_of::<(u64, X)>() == 96);
    assert!(std::mem::offset_of!(Table<u64>, release) == 32);
};
fn main() {
    black_box(drop_in_place::<[(Key, Value)]> as *const ());
    black_box(drop_in_place::<IntoIter<Key, Value>> as *const ());
    black_box(drop_in_place::<vec::IntoIter<A>> as *const ());
    black_box(drop_in_place::<A> as *const ());
    black_box(IntoIter::<u64, X>::next as *const ());
    black_box(drop_in_place::<vec::IntoIter<B>> as *const ());
    black_box(drop_in_place::<B> as *const ());
    black_box(IntoIter::<Key, Value>::next as *const ());
}
