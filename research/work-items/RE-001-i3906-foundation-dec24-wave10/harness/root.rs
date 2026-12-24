//! Final crate: links the functions with thin LTO. Compiled, never run. MIT.
mod jem;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

#[no_mangle]
pub extern "C" fn probe(name: &str) {
    let _ = black_box(base::address::parse_address(name));
    black_box(base::daily_liner::error_drop());
    let mut a = base::accumulator::Accumulator::new(name);
    a.add(black_box(3));
    black_box(&mut a);
}
