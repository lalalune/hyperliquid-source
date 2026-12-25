//! axum 0.6 server with the two routes that #115 adds in node/src/node.rs, "/evm" and "/info".
use axum::{body::Bytes, extract::{rejection::JsonRejection, ConnectInfo}, http::{HeaderMap, StatusCode}, response::{IntoResponse, Response}, routing::{post, MethodRouter}, Json, Router};
use axum_extra::extract::WithRejection;
use std::{net::{IpAddr, SocketAddr}, sync::{atomic::{AtomicU64, Ordering}, Arc}};
mod info;
use info::NodeInfoRequest;

pub struct ApiError(JsonRejection);
impl From<JsonRejection> for ApiError { fn from(e: JsonRejection) -> Self { ApiError(e) } }
impl IntoResponse for ApiError { fn into_response(self) -> Response { (StatusCode::UNPROCESSABLE_ENTITY, Json(self.0.to_string())).into_response() } }

#[derive(Default)]
pub struct State { pub n: AtomicU64, pub names: Vec<String> }

pub enum Body { Raw(HeaderMap, Bytes, StatusCode), Json { value: serde_json::Value, headers: HeaderMap } }

fn respond(reply: Option<Body>, status: StatusCode) -> Response {
    match reply {
        Some(Body::Raw(headers, bytes, status)) => (status, headers, bytes).into_response(),
        Some(Body::Json { value, headers }) => (status, headers, Json(value)).into_response(),
        None => (status, Json(())).into_response(),
    }
}

async fn answer(s: &State, r: NodeInfoRequest, ip: IpAddr) -> Option<Body> {
    tokio::time::sleep(std::time::Duration::from_millis(s.n.fetch_add(1, Ordering::Relaxed))).await;
    match r {
        NodeInfoRequest::Meta { dex } => Some(Body::Json { value: serde_json::Value::String(dex), headers: HeaderMap::new() }),
        NodeInfoRequest::OutcomeMeta => Some(Body::Raw(HeaderMap::new(), Bytes::from(ip.to_string()), StatusCode::OK)),
        _ => None,
    }
}

pub fn info(s: Arc<State>) -> MethodRouter {
    post(move |ConnectInfo(from): ConnectInfo<SocketAddr>, _: HeaderMap, WithRejection(Json(r), _): WithRejection<Json<NodeInfoRequest>, ApiError>| {
        let s = s.clone();
        async move { let a = answer(&s, r, from.ip()).await; let c = if a.is_some() { StatusCode::OK } else { StatusCode::INTERNAL_SERVER_ERROR }; respond(a, c) }
    })
}

pub fn evm(s: Arc<State>) -> MethodRouter {
    post(move |headers: HeaderMap, body: String| {
        let s = s.clone();
        async move { s.n.fetch_add(headers.len() as u64, Ordering::Relaxed); body }
    })
}

pub fn router(s: Arc<State>, with_evm: bool, with_info: bool) -> Option<Router> {
    let mut router: Option<Router> = None;
    if with_evm { router = Some(router.unwrap_or_else(Router::new).route("/evm", evm(s.clone()))); }
    if with_info { router = Some(router.unwrap_or_else(Router::new).route("/info", info(s))); }
    router
}

pub fn serve(router: Router, addr: SocketAddr) -> impl std::future::Future<Output = ()> {
    async move { axum::Server::bind(&addr).serve(router.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() }
}
