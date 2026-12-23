//! Axum 0.6 HTTP server with the peer address as connection info.
#![forbid(unsafe_code)]
use axum::extract::{ConnectInfo, Json};
use axum::{routing::{get, post}, Router};
use std::net::SocketAddr;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

async fn info(ConnectInfo(peer): ConnectInfo<SocketAddr>, Json(body): Json<serde_json::Value>) -> Json<serde_json::Value> {
    if peer.port() == 0 { Json(serde_json::Value::Null) } else { Json(body) }
}

async fn serve(addr: SocketAddr) -> hyper::Result<()> {
    let app = Router::new().route("/info", post(info)).route("/health", get(|| async { "ok" }));
    axum::Server::bind(&addr).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await
}

fn main() {
    let addr: SocketAddr = std::env::args().nth(1).and_then(|a| a.parse().ok()).expect("address");
    tokio::runtime::Runtime::new().expect("runtime").block_on(serve(addr)).expect("server");
}
