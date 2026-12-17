//! Clean-room source for the node 115 CoreWriter action argument decoders.
#![forbid(unsafe_code)]
mod core_writer;
mod weights;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    core_writer::run();
    weights::run();
}
