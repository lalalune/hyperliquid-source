// RE-001 #3906. MIT. Independently authored retention probe; never run.
#![forbid(unsafe_code)]
use node115_base::l1_map::L1Map;
use std::{collections::{BTreeMap, btree_map::IntoIter}, hint::black_box};
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(key_wrap)]
#[derive(Eq, PartialEq, Ord, PartialOrd)]
#[repr(transparent)]
struct Key(u64);
#[cfg(not(key_wrap))]
type Key = u64;
#[cfg(value_cell)]
type Value = std::cell::Cell<u64>;
#[cfg(value_pair)]
#[repr(C)]
struct Value(u32,u32);
#[cfg(value_drop)]
#[repr(transparent)]
struct Value(u64);
#[cfg(value_drop)]
impl Drop for Value { fn drop(&mut self) {} }
#[cfg(not(any(value_cell,value_pair,value_drop)))]
type Value = u64;
fn main() {
    black_box(BTreeMap::<Key, Value>::remove::<Key> as *const ());
    black_box(L1Map::<Key, Value>::remove as *const ());
    black_box(L1Map::<Key, Value>::entry as *const ());
    #[cfg(next)]
    black_box(<IntoIter<Key,Value> as Iterator>::next as *const ());
    #[cfg(back)]
    black_box(<IntoIter<Key,Value> as DoubleEndedIterator>::next_back as *const ());
    #[cfg(drop)]
    black_box(std::mem::drop::<IntoIter<Key,Value>> as *const ());
}
