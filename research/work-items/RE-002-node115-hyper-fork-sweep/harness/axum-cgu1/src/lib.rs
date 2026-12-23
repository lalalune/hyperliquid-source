#![forbid(unsafe_code)]
use axum::{routing::{get, post}, Json, Router};
async fn root() -> &'static str { "ok" }
async fn echo(Json(v): Json<serde_json::Value>) -> Json<serde_json::Value> { Json(v) }
pub fn app() -> Router { Router::new().route("/", get(root)).route("/info", post(echo)) }
pub trait KeepIoDrop { fn one<T>(&mut self, e: std::io::Error); fn two<T>(&mut self, e: [std::io::Error; 2]); }
impl KeepIoDrop for Router {
    #[inline(never)] fn one<T>(&mut self, e: std::io::Error) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
    #[inline(never)] fn two<T>(&mut self, e: [std::io::Error; 2]) { std::hint::black_box(core::mem::size_of::<T>()); drop(e) }
}
pub async fn serve(addr: std::net::SocketAddr) {
    std::hint::black_box([<Router as KeepIoDrop>::one::<u8> as *const (), <Router as KeepIoDrop>::two::<u8> as *const ()]);
    if let Err(e) = axum::Server::bind(&addr).serve(app().into_make_service()).await {
        let b: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
        std::hint::black_box(b);
    }
}
