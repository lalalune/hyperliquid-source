//! Axum 0.6 HTTP server with the peer address as connection info.
#![forbid(unsafe_code)]
pub mod fill;
use axum::extract::{ConnectInfo, Json};
use axum::{routing::{get, post}, Router};
use std::net::SocketAddr;

async fn info(ConnectInfo(peer): ConnectInfo<SocketAddr>, Json(body): Json<serde_json::Value>) -> Json<serde_json::Value> {
    if peer.port() == 0 { Json(serde_json::Value::Null) } else { Json(body) }
}

pub async fn serve(addr: SocketAddr) -> hyper::Result<()> {
    let app = Router::new().route("/info", post(info)).route("/health", get(|| async { "ok" }));
    axum::Server::bind(&addr).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await
}
pub fn run(addr: SocketAddr) {
    tokio::runtime::Runtime::new().expect("runtime").block_on(serve(addr)).expect("server");
}
