#![forbid(unsafe_code)]
//! Stand-ins for the crates around the request handler.
pub mod axum;
pub mod error;
pub mod request;
pub mod timer;

use axum::{BoxFuture, Decode, JsonRejection};
use bytes::Bytes;
use error::ActionError;
use http::HeaderMap;
use request::InfoRequest;
use std::hint::black_box;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};

/// Handler failure; `Other` needs no destructor.
pub enum Failure {
    Action(ActionError),
    Other,
}

/// 57 reply kinds, 0x120 bytes.
pub enum InfoResponse {
    Wide([u64; 35]),
    Text(String),
    List(Vec<String>),
    K03, K04, K05, K06, K07, K08, K09, K10, K11, K12, K13, K14, K15, K16,
    K17, K18, K19, K20, K21, K22, K23, K24, K25, K26, K27, K28, K29, K30,
    K31, K32, K33, K34, K35, K36, K37, K38, K39, K40, K41, K42, K43, K44,
    K45, K46, K47, K48, K49, K50, K51, K52, K53, K54, K55, K56,
}

impl Decode for InfoRequest {
    fn decode(bytes: &[u8]) -> Result<Self, JsonRejection> {
        match bytes.first() {
            Some(b'{') => Ok(InfoRequest::FileSnapshot { request: request::FileQuery::ReferrerStates, out_path: String::from_utf8_lossy(bytes).into_owned() }),
            Some(b'[') => Ok(InfoRequest::PerpDexs),
            Some(b' ') => Err(JsonRejection::Data(Box::new(std::io::Error::other("data")))),
            _ => Err(JsonRejection::Syntax(Box::new(std::io::Error::other("syntax")))),
        }
    }
}

/// Status, headers and body of an encoded reply.
pub type Raw = (HeaderMap, Bytes, http::StatusCode);

pub fn serialize(value: InfoResponse) -> Result<Raw, ActionError> {
    match value {
        InfoResponse::Wide(words) => Err(black_box(ActionError::E000((words[34] ^ words[0]) as u16))),
        InfoResponse::Text(text) => Ok((HeaderMap::new(), Bytes::from(text), http::StatusCode::OK)),
        InfoResponse::List(list) => Ok((HeaderMap::with_capacity(list.len()), Bytes::from(list.concat()), http::StatusCode::OK)),
        _ => Err(ActionError::E000(1)),
    }
}

/// Calendar time of 12 bytes.
#[derive(Clone, Copy)]
pub struct CalendarTime {
    pub date: i32,
    pub second: u32,
    pub nanosecond: u32,
}
#[inline(never)]
pub fn now() -> CalendarTime {
    let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    black_box(CalendarTime { date: (time.as_secs() / 86_400) as i32, second: (time.as_secs() % 86_400) as u32, nanosecond: time.subsec_nanos() })
}

pub struct Recorder {
    samples: Mutex<Vec<f64>>,
    words: [u64; 74],
}
impl Recorder {
    pub fn record(&self, seconds: f64) {
        if let Ok(mut samples) = self.samples.lock() {
            samples.push(seconds);
            black_box((&self.words, samples.len()));
        }
    }
}
pub static REQUEST_TIMER: LazyLock<Recorder> = LazyLock::new(|| black_box(Recorder { samples: Mutex::new(Vec::new()), words: [0; 74] }));

/// Network of the node.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Mainnet,
    Testnet,
    Sandbox,
    Local,
}

/// Object-safe request service.
pub trait Service: Send + Sync {
    fn handle<'a>(&'a self, request: InfoRequest, chain: Chain, local: bool, name: &'static str, ip: IpAddr) -> BoxFuture<'a, Result<InfoResponse, Failure>>;
}

#[derive(Clone)]
pub struct Shared {
    pub state: Arc<(u64, String)>,
    pub caches: Arc<(u64, Vec<String>)>,
    pub limits: Arc<(u64, Vec<u64>, String)>,
}
/// Second handle of the service.
pub struct Owner(pub u64, pub String, pub Vec<String>);

impl Service for Shared {
    fn handle<'a>(&'a self, request: InfoRequest, chain: Chain, local: bool, name: &'static str, ip: IpAddr) -> BoxFuture<'a, Result<InfoResponse, Failure>> {
        Box::pin(async move {
            let _ = (&request, &self, &chain, &ip, &local, &name);
            let keep = black_box([self.state.0; 9]);
            {
                let first = black_box([self.caches.0; 20]);
                timer::sleep(keep[3] as f64).await;
                black_box(&first);
            }
            black_box((&name, &ip));
            black_box((local, chain));
            timer::sleep(keep[1] as f64).await;
            black_box((&keep, self.limits.0));
            match request {
                InfoRequest::FileSnapshot { out_path, .. } => Ok(InfoResponse::Text(out_path)),
                _ => Err(Failure::Other),
            }
        })
    }
}

impl From<ActionError> for Failure {
    #[inline]
    fn from(error: ActionError) -> Self {
        Failure::Action(error)
    }
}

/// Error of a service that is not available.
#[derive(Debug)]
pub struct Unavailable;
impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("unavailable") }
}
impl std::error::Error for Unavailable {}
pub fn unavailable() -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(Unavailable)
}
