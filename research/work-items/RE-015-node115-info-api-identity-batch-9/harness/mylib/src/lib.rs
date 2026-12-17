#![forbid(unsafe_code)]
//! Request handler chain of the info server.
use bytes::Bytes;
use http::HeaderMap;
use myinner::axum::{BoxFuture, ConnectInfo, Handler, Json, Response};
use myinner::request::{to_value, InfoRequest, Kind, Weight};
use myinner::{now, serialize, timer::sleep, Chain, Failure, InfoResponse, Owner, Service, Shared, REQUEST_TIMER};
use serde_json::Value;
use std::future::Future;
use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Copy)]
pub struct UserIp {
    socket: IpAddr,
    forwarded: Option<IpAddr>,
}
impl UserIp {
    #[inline]
    fn address(&self) -> IpAddr {
        self.socket
    }
}

#[derive(Clone)]
pub struct InfoHandler {
    shared: Shared,
    chain: Chain,
}

pub struct Context {
    handler: InfoHandler,
    user_ip: UserIp,
}

pub enum Reply {
    Json { headers: HeaderMap, value: Value },
    Raw(HeaderMap, Bytes),
    Error,
}

pub struct Record {
    elapsed: Option<f64>,
    value: Value,
    weight: Weight,
    user_ip: UserIp,
    cached: bool,
    local: bool,
    kind: Kind,
}

fn seconds(start: Instant) -> f64 {
    let seconds = start.elapsed().as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

async fn delay() {
    sleep(0.014).await
}

impl InfoHandler {
    async fn handle(self, request: InfoRequest, ip: IpAddr) -> Result<InfoResponse, Failure> {
        let InfoHandler { shared, chain } = self;
        let name = request.name();
        shared.handle(request, chain.clone(), false, name, ip).await
    }
}

fn answer(context: Context, request: InfoRequest) -> impl Future<Output = Result<(HeaderMap, Bytes), Failure>> {
    async move {
        let value = context.handler.handle(request, context.user_ip.address()).await?;
        serialize(value)
    }
}

async fn run(request: InfoRequest, user_ip: UserIp, context: Context, slow: bool, local: bool) -> (Reply, u16, Option<Record>) {
    let start = Instant::now();
    let Ok(value) = to_value(&request) else {
        return (Reply::Error, 500, None);
    };
    let kind = Kind::from(&request);
    let weight = Weight::from(&request);
    let time = now();
    let cached = false;
    let elapsed = seconds(start);
    REQUEST_TIMER.record(elapsed);
    if slow {
        delay().await;
    }
    let start = Instant::now();
    let reply = match answer(context, request).await {
        Ok((headers, bytes)) => Reply::Raw(headers, bytes),
        Err(_) => Reply::Error,
    };
    let elapsed = seconds(start);
    let status = if matches!(reply, Reply::Error) { 500 } else { 200 };
    let _ = time;
    (reply, status, Some(Record { elapsed: Some(elapsed), value, weight, user_ip, cached, local, kind }))
}

async fn logged(request: InfoRequest, owner: Arc<Owner>, user_ip: UserIp, context: Context, slow: bool, local: bool) -> Response {
    let (reply, status, _) = run(request, user_ip, context, slow, local).await;
    respond(reply, status)
}

#[inline(never)]
fn respond(reply: Reply, status: u16) -> Response {
    black_box((reply, status));
    myinner::axum::text(http::StatusCode::from_u16(status).unwrap(), String::new())
}

async fn handle_request(request: InfoRequest, owner: Arc<Owner>, user_ip: UserIp, context: Context, slow: bool, local: bool) -> Response {
    logged(request, owner, user_ip, context, slow, local).await
}

pub fn route(owner: Arc<Owner>, handler: InfoHandler, request: http::Request<myinner::axum::Body>) -> BoxFuture<'static, Response> {
    let service = move |ConnectInfo(address): ConnectInfo<SocketAddr>, _headers: HeaderMap, Json(request): Json<InfoRequest>| {
        let user_ip = UserIp { socket: address.ip(), forwarded: None };
        let context = Context { handler: handler.clone(), user_ip };
        handle_request(request, owner.clone(), user_ip, context, false, false)
    };
    service.call(request, ())
}

pub fn run_all() {
    let shared = black_box(Shared { state: Arc::new((1, String::new())), caches: Arc::new((1, Vec::new())), limits: Arc::new((1, Vec::new(), String::new())) });
    let owner = black_box(Arc::new(Owner(1, String::new(), Vec::new())));
    let request = black_box(http::Request::new(myinner::axum::Body { kind: myinner::axum::BodyKind::Once(None), extra: None }));
    drop(black_box(route(owner, InfoHandler { shared, chain: black_box(Chain::Local) }, request)));
}
