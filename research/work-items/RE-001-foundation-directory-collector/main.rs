#![forbid(unsafe_code)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    use std::hint::black_box;
    black_box(base::fu::find as fn(&str) -> _);
    black_box(base::indexes as fn(_, _) -> _);
    black_box(base::fu::boxed_io as fn(_) -> _);
}
