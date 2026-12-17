//! Minimal cross-crate stubs for clean-room rustc 1.95.0 ThinLTO compilation
//! of z_forks/reth-rpc-server-types rpc_err (0x5bda990..0x5bdaabd, 301 B).
//! Zero external crates.io dependencies.

#![crate_type = "rlib"]
use std::hint::black_box;

#[repr(transparent)]
pub struct RawValue(str);

#[derive(Debug)]
pub struct JsonError(pub Box<ErrorImpl>);

#[derive(Debug)]
pub struct ErrorImpl {
    pub code: String,
    pub line: usize,
    pub column: usize,
}

impl Drop for JsonError {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!();
        }
        black_box(&self.0);
    }
}

pub struct ErrorObjectOwned {
    pub code: i32,
    pub message: String,
    pub data: Option<Box<RawValue>>,
}

#[inline(never)]
pub fn encode_prefixed(data: &[u8]) -> String {
    if black_box(false) {
        panic!();
    }
    black_box(data);
    String::new()
}

#[inline(never)]
pub fn to_raw_value(s: &String) -> Result<Box<RawValue>, JsonError> {
    if black_box(false) {
        panic!();
    }
    black_box(s);
    Err(JsonError(Box::new(ErrorImpl {
        code: String::new(),
        line: 1,
        column: 1,
    })))
}

#[inline(never)]
pub fn error_object_owned(
    code: i32,
    msg: String,
    data: Option<Box<RawValue>>,
) -> ErrorObjectOwned {
    if black_box(false) {
        panic!();
    }
    black_box((code, &msg, &data));
    ErrorObjectOwned {
        code,
        message: msg,
        data,
    }
}
