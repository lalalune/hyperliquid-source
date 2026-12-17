use foundation_map_replay as r;
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    b(r::lvcheck as fn(_, _, _, _, _));
    b(r::premove as fn(_, _) -> _);
}
