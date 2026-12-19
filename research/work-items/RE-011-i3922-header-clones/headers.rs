use axum::extract::{FromRequest, FromRequestParts};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn extract(parts: &mut http::request::Parts, req: http::Request<hyper::Body>) {
    drop(black_box(http::HeaderMap::from_request_parts(parts, &())));
    drop(black_box(String::from_request(req, &())));
}
fn main() {
    black_box(extract as fn(_, _));
}
