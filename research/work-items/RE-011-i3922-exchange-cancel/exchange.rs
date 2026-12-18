// MIT. RE-011 #3922. Compile-only cancellation model for the HTTP exchange.
// Reuse the timed reader from RE-011-i3922-send-raw-cancel.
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
use hyper::{Body, Method, Response};
use std::collections::BTreeMap;
type Params = Option<BTreeMap<&'static str, &'static str>>;
type Headers = Option<BTreeMap<&'static str, String>>;
struct Client {
    seconds: f64,
}
// Opaque first await. Only storage, unwind and response layout are modeled.
struct Request([u64; 75]);
impl Drop for Request {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
        if black_box(false) {
            panic!()
        }
    }
}
impl Future for Request {
    type Output = Result<Response<Body>, hyper::Error>;
    fn poll(self: Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
        std::task::Poll::Ready(black_box(Ok(Response::new(Body::empty()))))
    }
}
// Consume the two maps synchronously so their iterators do not cross an await.
fn prepare(params: Params, method: Method, headers: Headers, body: String) {
    if let Some(map) = params {
        for pair in map {
            black_box(pair);
        }
    }
    if let Some(map) = headers {
        for pair in map {
            black_box(pair);
        }
    }
    black_box((method, body));
}
async fn exchange(
    params: Params,
    method: Method,
    headers: Headers,
    body: String,
    client: &Client,
    path: &str,
) {
    prepare(params, method, headers, body);
    let mut resp = match Request([0; 75]).await {
        Ok(resp) => resp,
        Err(_) => return,
    };
    let name = path.to_string();
    let label = name.clone();
    timed(
        hyper::body::to_bytes(resp.body_mut()),
        &label,
        client.seconds,
        false,
    )
    .await;
    black_box(&resp);
}
fn main() {
    let f = exchange(
        black_box(None),
        Method::POST,
        black_box(None),
        String::new(),
        &Client { seconds: 0.1 },
        "body",
    );
    drop(black_box(Box::pin(f) as Call));
}
