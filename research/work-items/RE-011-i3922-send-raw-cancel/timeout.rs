// MIT. Node #115 write-forwarder timeout frames. Compile only.
// The result sink keeps metadata live without assuming a logging backend.
#![forbid(unsafe_code)]
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    time::{Duration, Instant},
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Call = Pin<Box<dyn Future<Output = ()> + Send>>;
async fn timed<F: Future>(request: F, name: &str, seconds: f64, flag: bool) {
    let start = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs_f64(seconds), request).await;
    let _ = black_box((start, name, seconds, flag, result));
}
fn main() {
    let mut body = hyper::Body::empty();
    drop(black_box(
        Box::pin(timed(hyper::body::to_bytes(&mut body), "body", 0.1, false))
            as Pin<Box<dyn Future<Output = ()> + '_>>,
    ));
    drop(black_box(Box::pin(timed(
        black_box(Box::pin(std::future::pending()) as Call),
        "send",
        0.1,
        false,
    )) as Call));
}
