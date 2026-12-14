use std::collections::{BTreeMap, BTreeSet, btree_map::VacantEntry};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn pin<K: Ord + 'static, V: 'static>() {
    black_box(BTreeMap::<K, V>::insert as *const ());
    black_box(VacantEntry::<'static, K, V>::insert as *const ());
}

fn main() {
    pin::<u64, [u8; 21]>();
    pin::<String, [u8; 4]>();
    black_box(BTreeSet::<[u64; 6]>::insert as *const ());
    black_box(BTreeSet::<[u32; 1]>::insert as *const ());

    // Same-size arguments with distinct calling conventions.
    pin::<[u64; 1], [u8; 21]>();
    pin::<String, u32>();
    black_box(BTreeSet::<u32>::insert as *const ());
}
