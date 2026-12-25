//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod deploy;
mod err;
mod spot_meta;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    #[cfg(k0)]
    deploy::w00::unit_box();
    std::hint::black_box(deploy::w00::check::<deploy::ShortState> as fn(_, _, _) -> _);
    std::hint::black_box(deploy::w00::check::<deploy::LongState> as fn(_, _, _) -> _);
    std::hint::black_box(deploy::w00::other_vectors::<deploy::ShortState> as fn(_, _, _, _, _, _));
}
