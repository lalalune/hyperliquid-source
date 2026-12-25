use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(nb::strip as fn(_) -> _);
    black_box(nb::encode_msg as fn(_) -> _);
}
