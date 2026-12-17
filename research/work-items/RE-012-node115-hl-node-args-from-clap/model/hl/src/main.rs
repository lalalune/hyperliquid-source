mod hl_node;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(<hl_node::Args as clap::StructOpt>::from_clap as *const ());
}
