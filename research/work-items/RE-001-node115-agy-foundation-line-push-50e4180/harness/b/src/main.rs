//! Compiled, never run.
#![forbid(unsafe_code)]
mod fill;
mod more;
mod report;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use report::*;
    fill::keep();
    more::keep();
    let f: fn(&mut base::Rolling, &Report) -> _ = std::hint::black_box(send);
    let _ = std::hint::black_box(f);
    std::hint::black_box(other_uses as *const ());
    std::hint::black_box(base::tidy::<String> as *const ());
}
