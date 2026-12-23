//! Keeps the function under comparison referenced. Never run.
use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let n = std::env::args().count();
    let r = std::panic::catch_unwind(|| {
        if black_box(n) > 5 {
            panic!("arguments {n}")
        }
    });
    if let Err(p) = r {
        black_box(base::panic_message(p));
    }
}
