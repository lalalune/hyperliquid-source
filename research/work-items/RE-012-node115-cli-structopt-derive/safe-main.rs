//! Layout `safe` of build.sh: StructOpt::from_args_safe in its own function, address taken so that it keeps
//! the external calling convention (returns the result pointer in RAX). Never run as evidence.
use structopt::StructOpt;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(&args());
    std::hint::black_box(ARGS);
}

static ARGS: fn() -> Result<node::hl_node::Args, structopt::clap::Error> = args;

#[inline(never)]
fn args() -> Result<node::hl_node::Args, structopt::clap::Error> {
    node::hl_node::Args::from_args_safe()
}
