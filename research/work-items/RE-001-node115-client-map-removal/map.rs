#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
    sync::Arc,
};
use tokio::sync::mpsc::UnboundedSender;
use up::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Map = Result<VecDeque<[u64; 4]>, BTreeMap<[u64; 4], ()>>;
struct Tail(VecDeque<[u64; 4]>, Map, [u64; 2]);
struct Counted<T>(UnboundedSender<T>, Arc<Count>, [u64; 3]);
pub struct Value((Counted<Item>, Counted<Other>), Tail, u64);
pub type Entry = (u64, Value);
#[unsafe(no_mangle)]
pub fn remove(m: &mut L1Map<u64, Value>, k: &u64) -> Option<Value> {
    m.remove(k)
}
#[unsafe(no_mangle)]
pub fn paths() {
    black_box(drop_in_place::<BTreeMap<u64, Value>> as *const ());
    black_box(drop_in_place::<L1Map<u64, Value>> as *const ());
    black_box(first as *const ());
    black_box(second as *const ());
    black_box(drop_in_place::<Value> as *const ());
    black_box(drop_in_place::<Entry> as *const ());
    black_box(drop_in_place::<Counted<Other>> as *const ());
}
#[unsafe(no_mangle)]
pub fn large(m: &mut BTreeMap<u64, Value>, k: &u64) -> Option<Value> {
    m.remove(k)
}
#[unsafe(no_mangle)]
pub fn retain_symbol() {
    black_box(BTreeMap::<u64, Value>::remove::<u64> as *const ());
    black_box(L1Map::<u64, Value>::remove as *const ());
}
type Tree = std::collections::btree_map::IntoIter<[u64; 4], ()>;
#[unsafe(no_mangle)]
pub fn visit(t: &mut Tree) -> Option<([u64; 4], ())> {
    t.next()
}
#[unsafe(no_mangle)]
pub fn clear(t: Tree) {
    drop(t);
}
