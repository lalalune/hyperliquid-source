//! Binary for s5.rs (jemalloc entry points from base.rs, as in hl.rs).
#[global_allocator]
static A: base::Jemalloc = base::Jemalloc;
fn main() { std::hint::black_box(s5::keep()); }
