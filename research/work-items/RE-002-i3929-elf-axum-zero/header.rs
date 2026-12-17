use axum::{Router, body::Body, http::Request};
use tower::Service;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn route(mut router: Router, request: Request<Body>)
    -> std::pin::Pin<Box<dyn std::future::Future<Output = axum::response::Response>>>
{
    Box::pin(async move { router.call(request).await.unwrap() })
}
fn main() {
    std::hint::black_box(route as fn(_, _) -> _);
}
