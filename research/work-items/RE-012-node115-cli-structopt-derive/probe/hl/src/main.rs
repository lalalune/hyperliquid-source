//! Keeps the argument parser reachable. Never run as evidence.
use structopt::StructOpt;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(&node::hl_node::Args::from_args());
}
