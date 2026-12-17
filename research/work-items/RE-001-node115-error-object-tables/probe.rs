#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::borrow::Cow;
use std::fmt::{Debug, Formatter, Result};

use serde_json::value::RawValue;
#[derive(Debug)]
pub enum Code {
    ParseError,
    OversizedRequest,
    InvalidRequest,
    MethodNotFound,
    ServerIsBusy,
    InvalidParams,
    InternalError,
    ServerError(i32),
}
#[derive(Debug)]
pub struct ErrorObject<'a> {
    pub code: Code,
    pub message: Cow<'a, str>,
    pub data: Option<Cow<'a, RawValue>>,
}
const _: () = assert!(std::mem::size_of::<ErrorObject>() == 56);
#[no_mangle]
pub fn render(value: &ErrorObject, f: &mut Formatter<'_>) -> Result {
    value.fmt(f)
}
fn main() {
    std::hint::black_box(render as *const ());
    std::hint::black_box((erase as *const (), display as *const ()));
    std::hint::black_box(<&Cow<RawValue> as Debug>::fmt as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<ErrorObject> as *const ());
}
impl std::fmt::Display for ErrorObject<'_> {
    fn fmt(&self, out: &mut Formatter<'_>) -> Result { write!(out, "{:?}", self) }
}
impl std::error::Error for ErrorObject<'_> {}
#[no_mangle]
pub fn erase<'a>(x: &'a ErrorObject<'static>) -> &'a dyn std::error::Error { x }
#[no_mangle]
pub fn display(x: &dyn std::error::Error) -> &dyn std::fmt::Display { x }
