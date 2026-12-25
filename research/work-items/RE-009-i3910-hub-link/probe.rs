use std::hint::black_box;
use hl_resid_btmap::{build_map, Ctx};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let n = black_box(2);
    let ctx = Ctx { base: 3 };
    black_box(build_map(&ctx, "db", n > 2));
    black_box(hl_resid_btmap::ballast::run(n));
}
