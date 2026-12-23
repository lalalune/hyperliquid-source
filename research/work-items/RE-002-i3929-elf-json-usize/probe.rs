use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let text = black_box("");
    let _ = black_box(serde_json::from_str::<usize>(text));
    let _ = black_box(serde_json::from_str::<u64>(text));
    let _ = black_box(serde_json::from_str::<String>(text));
    let _ = black_box(serde_json::from_str::<serde_json::Value>(text));
}
