use base::fu::*;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let name = black_box("scratch");
    black_box(tmp_path(name));
    black_box(tmp_path(black_box(name)));
    black_box(ensure_dirs(name).is_ok());
    black_box(ensure_dirs(black_box(name)).is_ok());
}
