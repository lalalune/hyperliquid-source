#![forbid(unsafe_code)]
use std::{collections::BTreeMap, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Model size, alignment and a potentially unwinding destructor only.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Value<const N: usize>([u64; N]);
impl<const N: usize> Drop for Value<N> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(true));
    }
}

// Keep the standard map methods available to ThinLTO without calling them.
fn register<K: Ord, V>() {
    black_box(BTreeMap::<K, V>::remove_entry::<K> as *const ());
    black_box(BTreeMap::<K, V>::remove::<K> as *const ());
    black_box(BTreeMap::<K, V>::pop_first as *const ());
    black_box(BTreeMap::<K, V>::pop_last as *const ());
    black_box(std::collections::btree_map::OccupiedEntry::<K, V>::remove_entry as *const ());
}

fn main() {
    #[cfg(previous)]
    register::<String, Value<14>>();
    #[cfg(layout)]
    register::<[u64; 8], Value<9>>();
    #[cfg(pair)]
    register::<Value<8>, Value<9>>();
}
