#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Key = [u8; 20];
type Field = [u8; 4];
type Values = (u64, Field, Field);

#[inline(never)]
fn project<const SECOND: bool>(map: &L1Map<Key, Values>) -> Vec<(Key, Field)> {
    map.iter()
        .map(|(key, value)| (*key, if SECOND { value.2 } else { value.1 }))
        .collect()
}

fn main() {
    std::hint::black_box(project::<false> as *const ());
    std::hint::black_box(project::<true> as *const ());
}
