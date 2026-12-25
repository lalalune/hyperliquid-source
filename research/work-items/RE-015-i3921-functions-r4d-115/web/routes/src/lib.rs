//! Replies of the information route with the real axum 0.6 conversion.
#![forbid(unsafe_code)]
use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use std::hint::black_box;

pub enum Reply {
    Raw(HeaderMap, Bytes, StatusCode),
    Json { value: Option<Value>, headers: HeaderMap },
}

#[inline(never)]
pub fn respond(reply: Option<Reply>, status: StatusCode) -> Response {
    match reply {
        Some(Reply::Raw(headers, bytes, status)) => (status, headers, bytes).into_response(),
        Some(Reply::Json { value, headers }) => (status, headers, Json(value)).into_response(),
        None => (status, Json(())).into_response(),
    }
}

/// Build device, no claim about the node: a second reply type whose conversion is compiled in the codegen unit of `Json<T>`.
/// It gives the releases of a JSON value and of an I/O error a second user there, takes the address of the latter, and calls the text
/// conversion directly, so that ThinLTO imports it at the default limit. In the node other code of that unit has these effects.
pub struct Held(pub Value, pub Option<std::io::Error>);
impl serde::Serialize for Held {
    #[inline]
    fn serialize<S: serde::Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        if let Some(e) = &self.1 {
            black_box(e as &(dyn std::error::Error + 'static));
            black_box(String::new().into_response());
        }
        out.serialize_unit()
    }
}
#[inline(never)]
pub fn held(value: Held) -> Response {
    Json(value).into_response()
}
