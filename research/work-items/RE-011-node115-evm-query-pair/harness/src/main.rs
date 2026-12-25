//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
mod query;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    use query::*;
    std::hint::black_box(gated::<1> as fn(&Context, Mode, Addr, [Addr; 1]) -> Option<[Word; 1]>);
    std::hint::black_box(gated_two as fn(&Context, Mode, Addr, [Addr; 2]) -> Option<[Word; 2]>);
}
