//! Link root of the harness. It is compiled and compared, never run.
mod jem_shim;
mod peers;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

base::filler!(p0 3 p1 4 p2 5 p3 6 p4 7 p5 8 p6 9 p7 10 p8 11 p9 12);

fn main() {
    black_box(peers::Conns::count_except as *const ());
    black_box(peers::show as *const ());
    black_box([p0, p1, p2, p3, p4, p5, p6, p7, p8, p9]);
}
