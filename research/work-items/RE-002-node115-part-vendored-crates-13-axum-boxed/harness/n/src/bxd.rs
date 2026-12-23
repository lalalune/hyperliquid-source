//! Response<String>::map(axum::body::boxed), the 24-byte body case of evm_rpc's method router.
use axum::response::Response;
use std::hint::black_box as bb;
use axum::http;

#[inline(never)]
pub fn boxed_string(r: http::Response<String>) -> Response {
    r.map(axum::body::boxed)
}

pub fn a(s: String) -> Response { http::Response::new(s).map(axum::body::boxed) }
pub fn b(s: String, c: u16) -> Response {
    let mut r = http::Response::new(s);
    *r.status_mut() = http::StatusCode::from_u16(c).unwrap_or_default();
    r.map(axum::body::boxed)
}
pub fn c(s: String) -> Response {
    let r = http::Response::builder().header("content-type", "application/json").body(s).unwrap();
    r.map(axum::body::boxed)
}
pub fn all(n: usize) -> usize {
    let mut t = 0;
    if n > 1 { t += bb(a(bb(String::from("a")))).status().as_u16() as usize; }
    if n > 2 { t += bb(b(bb(String::from("b")), 404)).status().as_u16() as usize; }
    if n > 3 { t += bb(c(bb(String::from("c")))).status().as_u16() as usize; }
    if n > 4 { t += bb(boxed_string(bb(http::Response::new(String::new())))).status().as_u16() as usize; }
    t
}

#[inline(never)]
pub fn via_into_response(r: http::Response<String>) -> Response {
    axum::response::IntoResponse::into_response(r)
}
#[inline(never)]
pub fn via_closure(r: http::Response<String>) -> Response {
    r.map(|b| axum::body::boxed(b))
}
#[inline(never)]
pub fn via_parts(r: http::Response<String>) -> Response {
    let (p, b) = r.into_parts();
    Response::from_parts(p, axum::body::boxed(b))
}
pub fn all2(n: usize) -> usize {
    let mut t = 0;
    if n > 5 { t += bb(via_into_response(bb(http::Response::new(String::new())))).status().as_u16() as usize; }
    if n > 6 { t += bb(via_closure(bb(http::Response::new(String::new())))).status().as_u16() as usize; }
    if n > 7 { t += bb(via_parts(bb(http::Response::new(String::new())))).status().as_u16() as usize; }
    t
}
