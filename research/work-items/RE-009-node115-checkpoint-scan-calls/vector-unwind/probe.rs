// Force emission of the two owning vector destructors without invoking them.
use std::ptr::drop_in_place;

#[cfg(sized_free)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box((
        drop_in_place::<Vec<(String, u64)>> as unsafe fn(_),
        drop_in_place::<Vec<String>> as unsafe fn(_),
    ));
}
