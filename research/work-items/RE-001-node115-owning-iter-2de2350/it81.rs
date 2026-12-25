#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map as Map;
use std::{collections::btree_map::IntoIter, hint::black_box, ptr::drop_in_place};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Table([usize; 4], fn(&mut usize, usize, usize));
#[repr(C)]
struct Data(&'static Table, usize, usize, usize);
impl Drop for Data {
    fn drop(&mut self) {
        (self.0.1)(&mut self.3, self.1, self.2);
    }
}
#[repr(C)]
struct Key(Data, usize);
#[repr(u64)]
enum Value {
    First(usize, Data),
    Other(usize),
    Third,
}
type Row = Map<Key, Value>;
fn keep<K, V>() {
    black_box(drop_in_place::<IntoIter<K, V>> as *const ());
    black_box(IntoIter::<K, V>::next as *const ());
}
enum Owning<K,V> {
    Small(std::collections::vec_deque::IntoIter<(K,V)>),
    Large(IntoIter<K,V>),
}
fn retain<K,V>() {
    keep::<K,V>();
    black_box(drop_in_place::<[(K,V)]> as *const ());
    black_box(drop_in_place::<Owning<K,V>> as *const ());
}
fn main() {
    retain::<Key,Value>();
    retain::<[u64;3],Row>();
}
