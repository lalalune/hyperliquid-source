// SPDX-License-Identifier: MIT
//! Raw response with the real Axum tuple implementation.
use axum_core::response::{IntoResponse, Response};
use bytes::Bytes;
use http::{
    header::{HeaderName, CONTENT_TYPE},
    HeaderMap, StatusCode,
};
type Raw = (HeaderMap, Bytes, StatusCode);
type Parts = (StatusCode, [(HeaderName, String); 1], Bytes);
#[inline(never)]
fn header(headers: &HeaderMap, key: &str) -> Option<String> {
    headers.get(key)?.to_str().ok().map(str::to_owned)
}
#[no_mangle]
pub fn raw_response(r: Raw) -> Response {
    let mime = header(&r.0, "content-type").unwrap_or_else(|| "application/json".to_owned());
    (r.2, [(CONTENT_TYPE, mime)], r.1).into_response()
}
// Preserve both public Rust interfaces for the comparison.
#[no_mangle]
pub fn accessor() -> fn(&HeaderMap, &str) -> Option<String> {
    header
}
#[no_mangle]
pub fn converter() -> fn(Parts) -> Response {
    Parts::into_response
}
#[no_mangle]
// Exercise the ordinary map insertion specialization in this build.
pub fn apply(
    m: &mut HeaderMap,
    key: HeaderName,
    v: http::HeaderValue,
) -> Option<http::HeaderValue> {
    m.insert(key, v)
}

// A second user of the same insertion machinery changes ThinLTO inlining.
#[cfg(append)]
#[no_mangle]
pub fn apply_more(m: &mut HeaderMap, key: HeaderName, v: http::HeaderValue) {
    m.append(key, v);
}
