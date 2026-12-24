#![forbid(unsafe_code)]
//! Request handler chain of the info server.
use http::HeaderMap;
use myinner::axum::{BoxBody, BoxFuture, ConnectInfo, Handler, IntoResponse, Json, Response};
use myinner::request::{duplicate, InfoRequest, Kind, Weight};
use myinner::{error::ActionError, now, serialize, timer::sleep, CalendarTime, Chain, Failure, InfoResponse, Owner, Service, Shared, REQUEST_TIMER, Raw};
use serde_json::Value;
use std::future::Future;
use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

/// Blocked request numbers. The node keeps no test of such a list.
const BLOCKED: [u8; 0] = [];
fn blocked(list: &[u8], number: u8) -> bool {
    list.iter().any(|entry| *entry == number)
}

/// Captured by the route closure and dropped in its body.
#[derive(Clone)]
struct Token;
impl Drop for Token {
    #[inline]
    fn drop(&mut self) {}
}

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
    chain: Chain,
    shared: Shared,
}

pub struct Context {
    handler: InfoHandler,
    user_ip: UserIp,
}

pub enum Body2 {
    Json { value: Value, headers: HeaderMap },
    Raw(Raw),
}
pub enum Reply {
    Body(Body2),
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
    let seconds = Instant::now().duration_since(start).as_secs_f64();
    if seconds.is_finite() { seconds } else { 0.0 }
}

async fn delay() {
    sleep(0.014).await
}

impl InfoHandler {
    async fn handle(self, request: InfoRequest, ip: IpAddr) -> Result<InfoResponse, Failure> {
        let InfoHandler { chain, shared } = self;
        let name = request.name();
        if blocked(&BLOCKED, 2) {
            return Err(Failure::Other);
        }
        shared.handle(request, chain.clone(), false, name, ip).await
    }
}

#[inline]
fn encode(value: InfoResponse) -> Result<Reply, ActionError> {
    serialize(value).map(|r| Reply::Body(Body2::Raw(r)))
}

fn answer(context: Context, request: InfoRequest) -> impl Future<Output = Result<Reply, Failure>> {
    async move {
        match encode(context.handler.handle(request, context.user_ip.address()).await?) {
            Ok(reply) => Ok(reply),
            Err(error) => Err(Failure::Action(error)),
        }
    }
}

async fn run(request: InfoRequest, user_ip: UserIp, context: Context, slow: bool, local: bool) -> (Reply, u16, Option<Record>) {
    let start = Instant::now();
    let value = match serde_json::to_value((|| duplicate(&request))()) {
        Ok(value) => value,
        Err(error) => {
            if blocked(&BLOCKED, 1) {
                black_box(&error);
            }
            return (Reply::Error, 500, None);
        }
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
    let elapsed;
    let (reply, status) = {
        let start = Instant::now();
        let reply = if blocked(&BLOCKED, 3) {
            Reply::Error
        } else {
            match answer(context, request).await {
                Ok(reply) => reply,
                Err(_) => Reply::Error,
            }
        };
        elapsed = seconds(start);
        let status = if matches!(reply, Reply::Error) { 500 } else { 200 };
        (reply, status)
    };
    let _ = time;
    (reply, status, Some(Record { cached, kind, elapsed: Some(elapsed), value, user_ip, weight, local }))
}

#[inline(never)]
fn send(owner: &Owner, record: &Record) {
    black_box((owner.0, record.elapsed));
}
#[inline]
fn store(owner: &Arc<Owner>, record: &Option<Record>) {
    if let Some(record) = record {
        if blocked(&BLOCKED, 1) {
            send(owner, record);
        }
    }
}

async fn logged(request: InfoRequest, slow: bool, user_ip: UserIp, owner: Arc<Owner>, context: Context, local: bool) -> Response {
    let (reply, status, record) = run(request, user_ip, context, slow, local).await;
    store(&owner, &record);
    drop(record);
    respond(reply, status)
}

/// Turns a handler reply into an HTTP response.
fn respond<B: From<Response>>(reply: Reply, status: u16) -> B {
    let status = http::StatusCode::from_u16(status).unwrap_or_default();
    let response = match reply {
        Reply::Body(Body2::Raw((headers, bytes, status))) => {
            let mut response = myinner::axum::bytes(status, bytes);
            *response.headers_mut() = headers;
            response
        }
        Reply::Error => myinner::axum::text(status, String::new()),
        Reply::Body(Body2::Json { value, headers }) => {
            let mut response = myinner::axum::text(status, value.to_string());
            response.headers_mut().extend(headers);
            response
        }
    };
    B::from(response)
}

async fn handle_request(request: InfoRequest, slow: bool, user_ip: UserIp, owner: Arc<Owner>, context: Context, local: bool) -> Response {
    logged(request, slow, user_ip, owner, context, local).await
}

pub fn route(owner: Arc<Owner>, handler: InfoHandler, request: http::Request<myinner::axum::Body>) -> BoxFuture<'static, Response> {
    let token = Token;
    let service = move |ConnectInfo(address): ConnectInfo<SocketAddr>, _headers: HeaderMap, Json(request): Json<InfoRequest>| {
        let user_ip = UserIp { socket: address.ip(), forwarded: None };
        let handler = handler.clone();
        let owner = owner.clone();
        let _token = token;
        handle_request(request, false, user_ip, owner, Context { handler, user_ip }, false)
    };
    service.call(request, ())
}

pub fn run_all() {
    drop(black_box(Box::pin(idle(black_box(1.0))) as BoxFuture<'static, ()>));
    drop(black_box(myinner::unavailable()));
    drop(black_box(Box::new(std::io::Error::other("run")) as Box<dyn std::error::Error + Send + Sync>));
    drop(black_box(respond::<Response>(Reply::Error, 400)));
    drop(black_box(None::<Failure>));
    drop(black_box(None::<myinner::error::ActionError>));
    drop(black_box(None::<myinner::error::Nested>));
    drop(black_box(None::<Box<myinner::error::Nested>>));
    let shared = black_box(Shared { state: Arc::new((1, String::new())), caches: Arc::new((1, Vec::new())), limits: Arc::new((1, Vec::new(), String::new())) });
    let owner = black_box(Arc::new(Owner(1, String::new(), Vec::new())));
    let request = black_box(http::Request::new(myinner::axum::Body { kind: myinner::axum::BodyKind::Once(None), extra: None }));
    drop(black_box(route(owner, InfoHandler { shared, chain: black_box(Chain::Local) }, request)));
}

/// Periodic pause of the background tasks.
async fn idle(seconds: f64) {
    sleep(seconds).await;
    black_box(seconds);
    sleep(seconds * 2.0).await;
}
