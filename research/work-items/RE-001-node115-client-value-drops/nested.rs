//! RE-001 #3929. Compile-only sender and collection layout probe. MIT.
#![allow(dead_code)]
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
#[cfg(not(flat))]
pub struct Value((Counted<Item>, Counted<Other>), Tail, u64);
#[cfg(not(vector))]
pub type Entry = (u64, Value);
#[cfg(vector)]
pub type Entry = (i64, Value);
#[unsafe(no_mangle)]
pub fn paths() {
    black_box(collect as *const ());
    black_box(release as *const ());
    black_box(first as *const ());
    black_box(second as *const ());
    #[cfg(not(entry))]
    black_box(drop_in_place::<Value> as *const ());
    #[cfg(entry)]
    black_box(drop_in_place::<Entry> as *const ());
    #[cfg(vector)]
    black_box(drop_in_place::<Vec<Entry>> as *const ());
    black_box(drop_in_place::<Counted<Other>> as *const ());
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

#[cfg(flat)]
pub struct Value(Counted<Item>, Counted<Other>, Tail, u64);
const _: () = {
    assert!(size_of::<Item>() == 24);
    assert!(size_of::<Other>() == 8);
    assert!(size_of::<Value>() == 168);
    assert!(size_of::<Entry>() == 176);
    assert!(std::mem::offset_of!(Entry, 1) == 8);
};
