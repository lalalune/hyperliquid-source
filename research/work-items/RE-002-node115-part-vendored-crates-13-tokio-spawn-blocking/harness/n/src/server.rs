use axum::extract::{ConnectInfo, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::net::SocketAddr;
use std::sync::Arc;
async fn a(State(s): State<Arc<String>>, ConnectInfo(c): ConnectInfo<SocketAddr>, Json(v): Json<serde_json::Value>) -> String { format!("{s}{c}{v}") }
async fn h() -> &'static str { "ok" }
pub async fn serve(addr: SocketAddr) -> anyhow::Result<()> {
    let app = Router::new().route("/a", post(a)).route("/h", get(h)).with_state(Arc::new(String::new()));
    axum::Server::bind(&addr).serve(app.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}
