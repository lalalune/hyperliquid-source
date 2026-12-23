use axum::extract::rejection::JsonRejection;
use axum::extract::FromRequest;
use axum::Json;
use axum_extra::extract::WithRejection;
use hyper::{Body, Request};
use std::future::Future;
use std::pin::Pin;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum InfoRequest {
    V0(String, u64, u64, u64, u64, u64),
    V1([u8; 20], u64),
    V2([u8; 20], u64),
    V3([u8; 20], u64),
    V4([u8; 20], u64),
    V5([u8; 20], u64),
    V6([u8; 20], u64),
    V7([u8; 20], u64),
    V8([u8; 20], u64),
    V9([u8; 20], u64),
    V10([u8; 20], u64),
    V11([u8; 20], u64),
    V12([u8; 20], u64),
    V13([u8; 20], u64),
    V14([u8; 20], u64),
    V15([u8; 20], u64),
    V16([u8; 20], u64),
    V17([u8; 20], u64),
    V18([u8; 20], u64),
    V19([u8; 20], u64),
    V20([u8; 20], u64),
    V21([u8; 20], u64),
    V22([u8; 20], u64),
    V23([u8; 20], u64),
    V24([u8; 20], u64),
    V25([u8; 20], u64),
    V26([u8; 20], u64),
    V27([u8; 20], u64),
    V28([u8; 20], u64),
    V29([u8; 20], u64),
    V30([u8; 20], u64),
    V31([u8; 20], u64),
    V32([u8; 20], u64),
    V33([u8; 20], u64),
    V34([u8; 20], u64),
    V35([u8; 20], u64),
    V36([u8; 20], u64),
    V37([u8; 20], u64),
    V38([u8; 20], u64),
    V39([u8; 20], u64),
    V40([u8; 20], u64),
    V41([u8; 20], u64),
    V42([u8; 20], u64),
    V43([u8; 20], u64),
    V44([u8; 20], u64),
    V45([u8; 20], u64),
    V46([u8; 20], u64),
    V47([u8; 20], u64),
    V48([u8; 20], u64),
    V49([u8; 20], u64),
    V50([u8; 20], u64),
    V51([u8; 20], u64),
    V52([u8; 20], u64),
    V53([u8; 20], u64),
    V54([u8; 20], u64),
}

impl<'de> serde::Deserialize<'de> for InfoRequest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(InfoRequest::V0(s, 0, 0, 0, 0, 0))
    }
}

pub struct Rej(pub JsonRejection);
impl From<JsonRejection> for Rej {
    fn from(r: JsonRejection) -> Self { Rej(r) }
}
impl axum::response::IntoResponse for Rej {
    fn into_response(self) -> axum::response::Response { self.0.into_response() }
}

type Out = Result<WithRejection<Json<InfoRequest>, Rej>, Rej>;

#[inline(never)]
pub fn make<'a>(req: Request<Body>, state: &'a ()) -> Pin<Box<dyn Future<Output = Out> + Send + 'a>> {
    <WithRejection<Json<InfoRequest>, Rej> as FromRequest<(), Body>>::from_request(req, state)
}


#[inline(never)]
pub fn dp0(p: http::request::Parts, b: Body, x: u8) -> u8 { if x == 0 { drop(b); drop(p); 1 } else { drop(p); drop(b); 0 } }

#[inline(never)]
pub fn dp1(p: http::request::Parts, b: Body, x: u8) -> u8 { if x == 1 { drop(b); drop(p); 1 } else { drop(p); drop(b); 0 } }

#[inline(never)]
pub fn dp2(p: http::request::Parts, b: Body, x: u8) -> u8 { if x == 2 { drop(b); drop(p); 1 } else { drop(p); drop(b); 0 } }

#[inline(never)]
pub fn dp3(p: http::request::Parts, b: Body, x: u8) -> u8 { if x == 3 { drop(b); drop(p); 1 } else { drop(p); drop(b); 0 } }

#[inline(never)]
pub fn dp4(p: http::request::Parts, b: Body, x: u8) -> u8 { if x == 4 { drop(b); drop(p); 1 } else { drop(p); drop(b); 0 } }

#[inline(never)]
pub fn dp5(p: http::request::Parts, b: Body, x: u8) -> u8 { if x == 5 { drop(b); drop(p); 1 } else { drop(p); drop(b); 0 } }

fn main() {
    let req = Request::new(Body::empty());
    let f = std::hint::black_box(make(req, &()));
    std::hint::black_box(&f);
    { let (p, b) = Request::new(Body::empty()).into_parts(); std::hint::black_box(dp0(p, b, std::hint::black_box(0))); }
    { let (p, b) = Request::new(Body::empty()).into_parts(); std::hint::black_box(dp1(p, b, std::hint::black_box(0))); }
    { let (p, b) = Request::new(Body::empty()).into_parts(); std::hint::black_box(dp2(p, b, std::hint::black_box(0))); }
    { let (p, b) = Request::new(Body::empty()).into_parts(); std::hint::black_box(dp3(p, b, std::hint::black_box(0))); }
    { let (p, b) = Request::new(Body::empty()).into_parts(); std::hint::black_box(dp4(p, b, std::hint::black_box(0))); }
    { let (p, b) = Request::new(Body::empty()).into_parts(); std::hint::black_box(dp5(p, b, std::hint::black_box(0))); }
    println!("{} {}", std::mem::size_of::<InfoRequest>(), std::mem::size_of::<Out>());
}
