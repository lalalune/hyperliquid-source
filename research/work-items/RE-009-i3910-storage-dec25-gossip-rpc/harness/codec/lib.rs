//! Stand-in for the binary codec: the error has 18 variants and 32 bytes.
use std::fmt;
#[repr(u8)]
pub enum DecodeError { V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14(u64), V15(Box<dyn std::error::Error + Send + Sync>), V16(u32, u64), V17(String) }
impl fmt::Display for DecodeError {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(std::hint::black_box("decode")) }
}
pub trait Decode: Sized { fn decode(bytes: &[u8], limit: u64) -> Result<Self, DecodeError>; }
pub trait Encode { fn encode(&self) -> Result<Vec<u8>, DecodeError>; }
