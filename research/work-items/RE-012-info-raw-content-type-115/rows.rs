// SPDX-License-Identifier: MIT
//! Node #115 raw reply projection. Batch 10 supplies the response model.
use bytes::Bytes;
use http::{
    header::{HeaderName, CONTENT_TYPE},
    HeaderMap, StatusCode,
};
use myinner::{axum::Response, Raw};
type Parts = (StatusCode, [(HeaderName, String); 1], Bytes);
// Probe for the downstream interface only. Error policy is unknown.
#[inline(never)]
fn respond(parts: Parts) -> Response {
    let (status, [(key, value)], body) = parts;
    let mut result = myinner::axum::bytes(status, body);
    result
        .headers_mut()
        .insert(key, http::HeaderValue::from_str(&value).unwrap());
    result
}
#[inline(never)]
fn header(headers: &HeaderMap, key: &str) -> Option<String> {
    headers.get(key)?.to_str().ok().map(str::to_owned)
}
#[no_mangle]
pub fn raw_response(r: Raw) -> Response {
    let mime = header(&r.0, "content-type").unwrap_or_else(|| "application/json".to_owned());
    respond((r.2, [(CONTENT_TYPE, mime)], r.1))
}
// Keep the general key and the returned pointer ABI visible to ThinLTO.
#[no_mangle]
pub fn accessor() -> fn(&HeaderMap, &str) -> Option<String> {
    header
}
