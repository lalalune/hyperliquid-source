use std::collections::BTreeSet;
use std::ptr::drop_in_place;

#[cfg(sized_free)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(drop_in_place::<BTreeSet<String>> as unsafe fn(_));
}
