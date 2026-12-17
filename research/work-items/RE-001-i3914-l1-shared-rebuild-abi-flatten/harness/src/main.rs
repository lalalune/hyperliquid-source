use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let collect: fn(_) -> _ = event_flatten_115::flatten_words;
    black_box(black_box(collect)(black_box(vec![[1;32],[2;32],[3;32]]).into_iter().flatten()));
}
