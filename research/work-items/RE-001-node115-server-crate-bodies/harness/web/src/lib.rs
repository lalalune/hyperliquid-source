//! axum 0.6 information server with a tagged JSON request behind WithRejection.
use axum::{extract::rejection::JsonRejection, http::StatusCode, response::{IntoResponse, Response}, routing::{get, post}, Extension, Json, Router};
use axum_extra::extract::WithRejection;
use std::sync::Arc;
#[derive(serde::Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Request { Meta, SpotMeta, UserState { user: String }, Orders { user: String, dex: Option<String> } }
pub struct ApiError(String);
impl From<JsonRejection> for ApiError { fn from(e: JsonRejection) -> Self { ApiError(e.to_string()) } }
impl IntoResponse for ApiError { fn into_response(self) -> Response { (StatusCode::BAD_REQUEST, Json(self.0)).into_response() } }
pub struct State { pub n: std::sync::atomic::AtomicU64 }
async fn info(Extension(s): Extension<Arc<State>>, WithRejection(Json(r), _): WithRejection<Json<Request>, ApiError>) -> Result<Json<serde_json::Value>, ApiError> {
    s.n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    match r {
        Request::Meta | Request::SpotMeta => Ok(Json(serde_json::Value::Null)),
        Request::UserState { user } => Ok(Json(serde_json::Value::String(user))),
        Request::Orders { user, dex } => dex.map(|d| Json(serde_json::Value::String(d + &user))).ok_or(ApiError(user)),
    }
}
async fn health() -> &'static str { "ok" }
pub fn router(s: Arc<State>) -> Router { Router::new().route("/info", post(info)).route("/health", get(health)).layer(Extension(s)) }
