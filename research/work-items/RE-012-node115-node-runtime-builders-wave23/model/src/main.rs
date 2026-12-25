use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(nb::log_writer(black_box("x")));
    black_box(nb::mk_c4(black_box(true), black_box(3), black_box(4)));
    black_box(nb::mk_c3(black_box(true), black_box(3), black_box(4)));
    black_box(nb::mk_a8(black_box(true), black_box([1; 20]), black_box(3), black_box(false), black_box(4)));
}
