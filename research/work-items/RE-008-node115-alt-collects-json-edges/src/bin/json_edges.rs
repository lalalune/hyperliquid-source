#![allow(dead_code)]
// The allocator is not a module here: it would change how the compiler splits this crate into units.
use std::hint::black_box;
use std::alloc::{GlobalAlloc, Layout};
use std::num::NonZeroUsize;
extern "C" { fn _rjem_malloc(size: usize) -> *mut u8; fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32); }
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
#[inline(always)]
fn flags(align: NonZeroUsize, size: usize) -> i32 {
    if align.get() <= 16 && align.get() <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(NonZeroUsize::new_unchecked(l.align()), l.size()) {
            0 => _rjem_malloc(l.size()),
            f => _rjem_mallocx(l.size(), f),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(NonZeroUsize::new_unchecked(l.align()), l.size()))
    }
}

use serde_json::value::{to_raw_value, RawValue, Value};
use std::borrow::Cow;
use std::mem::ManuallyDrop;

/// JSON-RPC error classes; the order gives the numbers 0 to 7 seen in #115.
pub enum ErrorCode { Parse, Oversized, InvalidRequest, MethodNotFound, Busy, InvalidParams, Internal, Server(i32) }
impl From<i32> for ErrorCode {
    #[inline(always)]
    fn from(code: i32) -> Self {
        match code {
            -32700 => ErrorCode::Parse,
            -32007 => ErrorCode::Oversized,
            -32600 => ErrorCode::InvalidRequest,
            -32601 => ErrorCode::MethodNotFound,
            -32602 => ErrorCode::InvalidParams,
            -32603 => ErrorCode::Internal,
            code => ErrorCode::Server(code),
        }
    }
}
pub struct ErrorObject { code: ErrorCode, message: Cow<'static, str>, data: Option<Cow<'static, RawValue>> }
pub fn owned<S: serde::Serialize, M: Into<String>>(code: i32, message: M, data: Option<S>) -> ErrorObject {
    let data = data.and_then(|d| to_raw_value(&d).ok());
    ErrorObject { code: code.into(), message: Cow::Owned(message.into()), data: data.map(Cow::Owned) }
}
/// 0x68-byte reply: a plain value, or an error with a message, optional data and a code.
pub enum Response { Done([u64; 2]), Failed(Failure) }
mod failure {
    use super::*;
    pub struct Failure { pub message: ManuallyDrop<String>, pub data: ManuallyDrop<Option<Value>>, pub code: i64 }
    // Drops the fields in order. Shared, so it is out of line until the units are linked, as in #115.
    impl Drop for Failure {
        fn drop(&mut self) { unsafe { ManuallyDrop::drop(&mut self.message); ManuallyDrop::drop(&mut self.data) } }
    }
}
use failure::Failure;
impl<'de> serde::Deserialize<'de> for Response {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> { d.deserialize_map(V) }
}
struct V;
impl<'de> serde::de::Visitor<'de> for V {
    type Value = Response;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("response") }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Response, A::Error> {
        let mut r = Response::Done([0; 2]);
        while let Some(k) = a.next_key::<String>()? {
            r = if k == "result" { Response::Done(a.next_value()?) } else { Response::Failed(Failure { message: ManuallyDrop::new(k), data: ManuallyDrop::new(a.next_value()?), code: 0 }) }
        }
        Ok(r)
    }
}
#[inline(never)] unsafe fn v(p: *mut Value, q: *mut Value) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
#[inline(never)] unsafe fn w(p: *mut Failure, q: *mut Failure) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
#[inline(never)] unsafe fn r(p: *mut serde_json::Result<Box<RawValue>>, q: *mut serde_json::Result<Box<RawValue>>) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
fn main() { black_box((owned::<Value, String> as fn(i32, String, Option<Value>) -> ErrorObject as *const (), serde_json::from_str::<Response> as fn(&'static str) -> serde_json::Result<Response> as *const (), v as *const (), w as *const (), r as *const (), to_raw_value::<Value> as *const ())); }
