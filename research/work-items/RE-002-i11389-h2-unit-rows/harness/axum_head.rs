#![allow(dead_code)]
use axum::extract::{ConnectInfo, Json};
use axum::{routing::{get, post}, Router};
use std::net::SocketAddr;
async fn info(ConnectInfo(peer): ConnectInfo<SocketAddr>, Json(body): Json<serde_json::Value>) -> Json<serde_json::Value> {
    if peer.port() == 0 { Json(serde_json::Value::Null) } else { Json(body) }
}
async fn serve(addr: SocketAddr) -> hyper::Result<()> {
    let app = Router::new().route("/info", post(info)).route("/health", get(|| async { "ok" }));
    axum::Server::bind(&addr).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await
}
pub fn drive(n: usize) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    if n > 7 { println!("{:?}", rt.block_on(serve(std::hint::black_box("127.0.0.1:1".parse().unwrap()))).is_ok()); }
    println!("{}", PADS[n % PADS.len()](n as u64));
}
