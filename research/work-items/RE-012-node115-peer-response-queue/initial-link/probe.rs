extern crate tikv_jemallocator;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../../src/node115-peer-queue/selection.rs"]
pub mod selection;
#[path = "../../../../src/node115-peer-queue/initial.rs"]
pub mod initial;

#[no_mangle]
pub fn initial_keys(keys: std::slice::Iter<'_, selection::Key>) -> Vec<selection::Key> {
    initial::collect_initial(keys)
}

fn main() {
    let keys = std::hint::black_box(&[[0; 4]; 16][..]);
    std::hint::black_box(initial_keys(keys.iter()));
}
