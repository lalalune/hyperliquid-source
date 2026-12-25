//! Compiled, never run.
mod fill;
mod jem;
mod more;
mod report;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
fn main() {
    use report::*;
    fill::keep();
    more::keep();
    let f: fn(&mut base::Rolling, &Report) -> _ = std::hint::black_box(send);
    let _ = std::hint::black_box(f);
    std::hint::black_box(base::tidy::<String> as *const ());
}
