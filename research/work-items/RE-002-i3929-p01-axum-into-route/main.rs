//! MIT. axum 0.8.4 Router::route + post() for a handler closure with 40 bytes of captures (node 115 0x2dd6b50).
//! The capture types are stand-ins: only their size (40 B) and the presence of drop glue shape the into_route body.
use axum::{routing::post, Router};
use std::hint::black_box;
use std::sync::Arc;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub struct Shared(Arc<String>, Arc<Vec<u8>>, Arc<Vec<u64>>, u64);

/// 40-byte handler: a 32-byte value, then an Arc (node 115 drops +8 first, then the Arc at +0).
#[inline(never)]
pub fn build(shared: Shared, state: Arc<Vec<String>>) -> Router {
    Router::new().route("/info", post(move |body: String| async move {
        black_box(&shared);
        black_box(&state);
        body
    }))
}

/// Negative control: the same route with a 32-byte handler (one Arc fewer).
#[inline(never)]
pub fn control(a: Arc<String>, b: Arc<Vec<u8>>, c: Arc<Vec<u64>>, d: u64) -> Router {
    Router::new().route("/control", post(move |body: String| async move {
        black_box((&a, &b, &c, &d));
        body
    }))
}

fn main() {
    let s = Shared(Arc::new(String::new()), Arc::new(Vec::new()), Arc::new(Vec::new()), 4);
    black_box(build(s, Arc::new(Vec::new())));
    black_box(control(Arc::new(String::new()), Arc::new(Vec::new()), Arc::new(Vec::new()), 5));
}
