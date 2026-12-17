// MIT. Ownership model for the destructor only. No I/O.
#![forbid(unsafe_code)]
use std::{
    future::Future,
    hint::black_box,
    pin::Pin,
    time::{Duration, Instant},
};
mod global {
    #[global_allocator]
    static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}
type Call = Pin<Box<dyn Future<Output = ()> + Send>>;
async fn timed<F: Future>(request: F, name: &str, seconds: f64, flag: bool) {
    let start = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs_f64(seconds), request).await;
    let _ = black_box((start, name, seconds, flag, result));
}
use hyper::Method;
use std::collections::BTreeMap;
type Params = Option<BTreeMap<&'static str, &'static str>>;
type Headers = Option<BTreeMap<&'static str, String>>;
struct Client {
    seconds: f64,
}
async fn request(
    params: Params,
    method: Method,
    headers: Headers,
    body: String,
    client: &Client,
    path: &str,
) {
    // Opaque live fields. Names and scalar contents are hypotheses.
    let meta = black_box([0u64; 3]);
    let log = black_box(String::new());
    let uri = black_box((String::new(), [0u64; 8]));
    // Partial moves and early exits model the observed drop flags.
    if black_box(false) {
        return;
    }
    if let Some(map) = headers {
        for pair in map {
            black_box(pair);
        }
    }
    if black_box(false) {
        return;
    }
    if let Some(map) = params {
        for pair in map {
            black_box(pair);
        }
    }
    if black_box(false) {
        return;
    }
    let m = method;
    let moved = body;
    if black_box(false) {
        return;
    }
    black_box((m, moved));
    let name = path.to_string();
    let call = black_box(Box::pin(std::future::pending()) as Call);
    timed(call, &name, client.seconds, false).await;
    black_box((meta, path, &uri, &log, &name));
}
fn main() {
    let f = request(
        black_box(None),
        Method::POST,
        black_box(None),
        String::new(),
        &Client { seconds: 0.1 },
        "body",
    );
    drop(black_box(Box::pin(f) as Call));
}
