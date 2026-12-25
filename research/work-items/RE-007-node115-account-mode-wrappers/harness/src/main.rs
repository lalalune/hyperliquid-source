//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod state;
mod wrap;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(lookup::discard as fn(_));
    std::hint::black_box((wrap::one::<0> as fn(_, _, _, _) -> _, wrap::one::<0xb70> as fn(_, _, _, _) -> _));
    std::hint::black_box((wrap::vary::<0> as fn(_, _, _, _, _, _), wrap::vary::<0xb70> as fn(_, _, _, _, _, _)));
}
