use std::{future::Future, pin::Pin, hint::black_box};
use hyper::{Body, Response, Request};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn exchange(req: Request<Body>) -> Pin<Box<dyn Future<Output=Result<Response<Body>, hyper::Error>> + Send>> {
    let c = hyper::Client::builder().build(hyper_tls::HttpsConnector::new());
    Box::pin(c.request(req))
}
fn main() {
    black_box(hl_dualtls::exchange as fn(_) -> _);
    black_box(exchange as fn(_) -> _);
}
