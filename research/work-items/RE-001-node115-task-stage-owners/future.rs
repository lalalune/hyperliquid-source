#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let messages = black_box(Vec::<String>::new());
    black_box(tokio::spawn(async move {
        for line in messages {
            tokio::task::yield_now().await;
            black_box(line);
        }
    }));
}
