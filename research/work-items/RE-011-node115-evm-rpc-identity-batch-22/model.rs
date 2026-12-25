//! JSON-RPC over HTTP: one request or a batch per body, served through axum's three-extractor handler.
use axum::extract::ConnectInfo;
use axum::handler::Handler;
use axum::response::Response;
use base::{ApiError, Check, Limiter, LockId, Log, text};
use http1::Extensions;
use jsonrpsee_core::server::{BatchResponseBuilder, ConnectionId, MethodCallback, MethodResponse, Methods};
use jsonrpsee_types::{error::reject_too_big_batch_request, ErrorCode, ErrorObject, Id, InvalidRequest, Request};
use parking_lot::Mutex;
use serde::de::IgnoredAny;
use serde_json::value::RawValue;
use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

const LIMIT: usize = 1 << 20;
const MAX_CALLS: usize = 20;

#[derive(Clone)]
pub struct Shared { limiter: Arc<Limiter>, log: Arc<Mutex<Log>>, methods: Methods }
struct Outcome<'a> { method: Option<&'static str>, raw: &'a str, reply: MethodResponse }
#[allow(dead_code)]
struct Entry<'a> { reply: String, raw: &'a str, method: Option<&'static str> }

/// Stand-in for the timed limiter check (0x29c15b0). It is long only so that it stays out of line.
fn scope<T>(lock: &T, run: &Check<'_>, wait: u32, at: &'static std::panic::Location<'static>) -> bool {
    macro_rules! step { ($($k:literal)*) => { $(
        black_box((lock as *const T as usize, run as *const _ as usize, wait, at, $k));
        if black_box(false) { panic!() }
    )* } }
    step!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
    black_box(true)
}

/// Calls on the locked log. The node compiles all three to nothing but the entry drops.
trait Record {
    fn note(&mut self, start: &Instant, ip: &IpAddr, reply: &String);
    fn single(&mut self, start: &Instant, ip: &IpAddr, reply: &MethodResponse, raw: &str, method: Option<&'static str>);
    fn record(&mut self, start: &Instant, ip: &IpAddr, entry: Entry<'_>);
}
impl Record for Log {
    #[inline(always)]
    fn note(&mut self, _: &Instant, _: &IpAddr, _: &String) {}
    #[inline(always)]
    fn single(&mut self, _: &Instant, _: &IpAddr, _: &MethodResponse, _: &str, _: Option<&'static str>) {}
    #[inline(always)]
    fn record(&mut self, _: &Instant, _: &IpAddr, _: Entry<'_>) {}
}

#[inline(always)]
fn client(_: &axum::http::HeaderMap, addr: SocketAddr) -> IpAddr { addr.ip() }

fn handle(shared: Shared, addr: SocketAddr, headers: axum::http::HeaderMap, body: String) -> impl std::future::Future<Output = axum::http::Response<String>> {
    let Shared { limiter, log, methods } = shared;
    async move {
        let start = Instant::now();
        let (weight, batch) = if body.starts_with('[') {
            match serde_json::from_str::<Vec<&RawValue>>(&body) {
                Ok(calls) => (calls.len().max(1), Some(Ok(calls))),
                Err(e) => (5, Some(Err(e))),
            }
        } else { (1, None) };
        let ip = client(&headers, addr);
        let reply = if scope::<Limiter>(&limiter, &Check { lock: &limiter, ip: &ip, weight: &weight, id: &LockId::new("evm_rpc/src/method_router.rs", 96) }, 0, std::panic::Location::caller()) {
            let reply = MethodResponse::error(Id::Null, ApiError::Limited).into_json().get().to_owned();
            log.lock().note(&start, &ip, &reply);
            reply
        } else {
            match batch {
                Some(batch) => match batch {
                    Ok(calls) => {
                        let (reply, entries) = many(&methods, calls, ip).await;
                        match entries {
                            Some(entries) => {
                                let mut log = log.lock();
                                for entry in entries { log.record(&start, &ip, entry); }
                            }
                            None => { log.lock().note(&start, &ip, &reply); }
                        }
                        reply
                    }
                    Err(_) => {
                        let reply = text(MethodResponse::error(Id::Null, ErrorObject::from(ErrorCode::ParseError)));
                        log.lock().note(&start, &ip, &reply);
                        reply
                    }
                },
                None => {
                    let Outcome { reply, raw, method } = dispatch(&methods, &body, ip).await;
                    log.lock().single(&start, &ip, &reply, raw, method);
                    reply.into_json().get().to_owned()
                }
            }
        };
        // The body moves in through a closure; see the README.
        axum::http::Response::builder().header("Content-Type", "application/json").body(()).map(|r| r.map(|_| reply)).unwrap()
    }
}

async fn many<'a>(methods: &Methods, calls: Vec<&'a RawValue>, ip: IpAddr) -> (String, Option<Vec<Entry<'a>>>) {
    if calls.is_empty() {
        return (text(MethodResponse::error(Id::Null, ErrorObject::from(ErrorCode::InvalidRequest))), None);
    }
    if calls.len() > MAX_CALLS {
        return (text(MethodResponse::error(Id::Null, reject_too_big_batch_request(MAX_CALLS))), None);
    }
    let mut entries = Vec::new();
    let mut builder = BatchResponseBuilder::new_with_limit(LIMIT);
    for call in calls {
        let Outcome { reply, raw, method } = dispatch(methods, call.get(), ip).await;
        let copy = reply.as_json().get().to_owned();
        if let Err(e) = builder.append(reply) { return (text(e), None); }
        entries.push(Entry { reply: copy, raw, method });
    }
    if builder.is_empty() {
        (String::new(), Some(Vec::new()))
    } else {
        let batch = builder.finish();
        (text(MethodResponse::from_batch(batch)), Some(entries))
    }
}

async fn dispatch<'a>(methods: &Methods, input: &'a str, ip: IpAddr) -> Outcome<'a> {
    if serde_json::from_str::<IgnoredAny>(input).is_err() {
        return Outcome { reply: MethodResponse::error(Id::Null, ErrorObject::from(ErrorCode::ParseError)), raw: input, method: None };
    }
    if let Ok(request) = serde_json::from_str::<Request<'_>>(input) {
        let id = request.id.clone();
        let params = jsonrpsee_types::Params::new(request.params.as_ref().map(|v| v.get()));
        let mut extensions = Extensions::new();
        extensions.insert(ip);
        if let Some((name, callback)) = methods.method_with_name(request.method_name()) {
            return Outcome {
                method: Some(name),
                raw: input,
                reply: match callback {
                    MethodCallback::Sync(call) => call(id, params, LIMIT, extensions),
                    MethodCallback::Async(call) => call(id.into_owned(), params.into_owned(), ConnectionId(0), LIMIT, extensions).await,
                    _ => MethodResponse::error(request.id, ErrorObject::from(ErrorCode::MethodNotFound)),
                },
            };
        }
        return Outcome { reply: MethodResponse::error(request.id, ErrorObject::from(ErrorCode::MethodNotFound)), raw: input, method: None };
    }
    let id = match serde_json::from_str::<InvalidRequest<'_>>(input) { Ok(req) => req.id, Err(_) => Id::Null };
    Outcome { reply: MethodResponse::error(id, ErrorObject::from(ErrorCode::InvalidRequest)), raw: input, method: None }
}

fn route(shared: Shared, req: axum::http::Request<axum::body::Body>) -> impl std::future::Future<Output = Response> {
    let call = move |ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: axum::http::HeaderMap, body: String| handle(shared, addr, headers, body);
    Handler::call(call, req, ())
}

#[inline(never)]
pub fn entry() {
    black_box(scope::<Limiter> as fn(_, _, _, _) -> _);
    black_box(std::ptr::drop_in_place::<std::borrow::Cow<'_, str>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    black_box(route as fn(_, _) -> _);
    black_box(Extensions::insert::<IpAddr> as fn(&mut Extensions, IpAddr) -> Option<IpAddr>);
}

/// Keeps the I/O error drop a call instead of an inlined copy.
#[used]
static KEEP_IO: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place::<std::io::Error>;
/// Unrelated iterator drops. Their size decides which generics share a codegen unit.
pub fn filler() {
    macro_rules! hold { ($($n:literal)*) => { $( drop(black_box(Vec::<(String, [u8; $n])>::new()).into_iter()); )* } }
    hold!(8 16 24 32 40 48 56 64 72 80 88 96);
}
