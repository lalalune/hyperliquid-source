//! Shared state and out-of-line callees of the JSON-RPC route. Bodies are stand-ins; only their interfaces are used.
use jsonrpsee_core::server::MethodResponse;
use jsonrpsee_types::{ErrorObject, ErrorObjectOwned};
use parking_lot::Mutex;
use std::hint::black_box;
use std::net::IpAddr;

pub struct Limits(pub Vec<u64>);
pub struct Limiter(pub Mutex<Limits>);
pub struct Log(pub Vec<String>);
pub struct LockId { pub file: &'static str, pub line: u32 }

/// `0x26` is the tag the route stores. The caller's stack slots need a type of at least 48 bytes.
#[allow(dead_code)]
#[repr(u8)]
pub enum ApiError { Text(String) = 0, Big([u64; 7]) = 1, Limited = 0x26 }
impl From<ApiError> for ErrorObjectOwned {
    #[inline(never)]
    fn from(e: ApiError) -> Self { black_box(&e); ErrorObject::owned(1, "limited", None::<()>) }
}
pub struct Check<'a> { pub lock: &'a Limiter, pub ip: &'a IpAddr, pub weight: &'a usize, pub id: &'a LockId }
impl LockId { #[inline] pub fn new(file: &'static str, line: u32) -> Self { Self { file, line } } }

/// The text of a response (0x16bff00).
#[inline(never)]
pub fn text(r: MethodResponse) -> String { r.to_json().get().to_owned() }

pub fn parse_any(s: &str) -> bool { serde_json::from_str::<serde::de::IgnoredAny>(s).is_ok() }
pub fn parse_request(s: &str) -> Option<jsonrpsee_types::Request<'_>> { serde_json::from_str(s).ok() }
pub fn parse_id(s: &str) -> Option<jsonrpsee_types::Id<'_>> { serde_json::from_str::<jsonrpsee_types::InvalidRequest<'_>>(s).ok().map(|r| r.id) }

// The node keeps landing pads around both shared-state releases, so these drops may unwind.
impl Drop for Limits { #[inline(never)] fn drop(&mut self) { if black_box(self.0.len()) == usize::MAX { panic!() } } }
impl Drop for Log { #[inline(never)] fn drop(&mut self) { if black_box(self.0.len()) == usize::MAX { panic!() } } }
