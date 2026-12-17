#![forbid(unsafe_code)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod liner {
    include!("../../../src/node115-base/src/liner.rs");
    include!("diagnostics.rs");
}

fn main() {
    liner::roots();
}
