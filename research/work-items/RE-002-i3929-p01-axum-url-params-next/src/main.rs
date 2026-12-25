#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use axum::{body::Body, extract::Path, http::Request, routing::get, Router};
use tower::ServiceExt;

async fn item(Path(id): Path<String>) -> String { id }

fn main() {
    let app: Router = Router::new().route("/item/:id", get(item));
    let req = Request::builder().uri("/item/7").body(Body::empty()).unwrap();
    let mut fut = std::pin::pin!(app.oneshot(req));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let r = std::future::Future::poll(fut.as_mut(), &mut cx);
    std::hint::black_box(&r);
}
