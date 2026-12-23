// Probe for the futures-task no-op waker used by FutureExt::now_or_never (node 115, MIT).
use futures_util::FutureExt;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let fut: std::pin::Pin<Box<dyn std::future::Future<Output = u64>>> = black_box(Box::pin(std::future::ready(7u64)));
    println!("{:?}", fut.now_or_never());
}
