//! RE-002 #3929. Instantiate Hyper 0.14 H2 handling for an Axum boxed body.
#![forbid(unsafe_code)]
use hyper::{Body, Request, Response, server::conn::Http, service::service_fn};
use std::{convert::Infallible, hint::black_box};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn serve() {
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let (endpoint, _peer) = tokio::io::duplex(1024);
    let service = service_fn(|_: Request<Body>| async {
        Ok::<_, Infallible>(Response::new(axum_core::body::boxed(Body::empty())))
    });
    let _ = rt.block_on(Http::new().http2_only(true).serve_connection(endpoint, service));
}

fn main() {
    black_box(serve as fn());
    black_box(std::ptr::drop_in_place::<hyper::Error> as unsafe fn(*mut hyper::Error));
}
