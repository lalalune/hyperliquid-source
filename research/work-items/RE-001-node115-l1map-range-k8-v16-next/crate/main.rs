use l1map_range_k8_v16 as r;
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    b(r::or_default as fn(_) -> _);
    b(r::entry as fn(_, _) -> _);
    b(r::pentry as fn(_, _) -> _);
    b(r::pinsert as fn(_, _, _) -> _);
    b(r::premove as fn(_, _) -> _);
    b(r::lremove as fn(_, _) -> _);
    b(r::prange as fn(_, _) -> _);
    b(r::prange_next as fn(_) -> _);
    b(r::k8range as fn(_, _) -> _);
    b(r::k8range_next as fn(_) -> _);
}
