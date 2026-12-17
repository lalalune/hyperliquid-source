//! Buffered JsonRpcResult fallback at #115 0x1751458.
#![forbid(unsafe_code)]
#[path = "raw_custom.rs"]
pub mod custom;
#[path = "untagged.rs"]
mod untagged;
use custom::Custom;

/// The borrowed diagnostic at 0x17421f0 becomes an owned custom record.
#[inline(never)]
pub fn from_text(text: &str) -> Box<Custom> {
    Custom::from_rendered(text.to_owned())
}

pub fn decode<C, T>(
    buffered: Result<C, Box<Custom>>,
    success: impl FnOnce(&C) -> Result<T, Box<Custom>>,
    error: impl FnOnce(&C) -> Result<T, Box<Custom>>,
) -> Result<T, Box<Custom>> {
    untagged::decode_result(buffered, success, error, from_text)
}
