//! anyhow::Error::from::<http::Error> as built by a request forwarder.
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn build(uri: &str, body: Vec<u8>) -> anyhow::Result<http::Request<Vec<u8>>> {
    let req = http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("Content-Type", "application/json")
        .body(body)?;
    Ok(req)
}

fn main() {
    let r = build(black_box("http://x/"), black_box(vec![1]));
    if let Err(e) = r { black_box(e.to_string()); }
}
