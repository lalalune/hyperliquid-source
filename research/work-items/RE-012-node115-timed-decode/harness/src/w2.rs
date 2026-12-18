//! DecodeError, T160 and decode_160, copied from RE-012-i3911-net-utils-maybe-block-in-place-wave2/lib.rs.
use std::hint::black_box;

/// Complete 18-variant `DecodeError` layout (32 B, discriminants `0..=17`,
/// placing `Result<T24, DecodeError>::Ok` at tag `0x12`).
#[allow(dead_code)]
pub enum DecodeError {
    V0(usize),
    V1,
    V2,
    V3(u8, u8),
    V4(u8),
    V5(&'static str, &'static u64, u32),
    V6(usize, Option<u8>),
    V7([u8; 4]),
    V8(u8),
    V9(usize, usize),
    V10(u64),
    V11(&'static str),
    V12(&'static str),
    V13(&'static str),
    V14(String),
    V15(usize),
    V16(u64, u32),
    V17([u64; 3]),
}

/// Six-variant 160-byte enum whose variant 0 begins with a `Vec<u8>` (capacity
/// niche `0x8000000000000000..`), placing `Result<T160, DecodeError>::Err` at
/// the exact node #115 niche discriminant `0x8000000000000005`.
#[allow(dead_code)]
pub enum T160 {
    V0(crate::typed::T24Drop, [u64; 17]),
    V1([u64; 19]),
    V2([u64; 19]),
    V3([u64; 19]),
    V4([u64; 19]),
    V5([u64; 19]),
}

#[inline(never)]
pub fn decode_24(bytes: &[u8], tag: u64, limit: u64) -> Result<([u64; 3], usize), DecodeError> {
    if black_box(false) {
        panic!("{:?} {} {}", bytes, tag, limit);
    }
    if black_box(false) {
        return Err(DecodeError::V1);
    }
    Ok(([0; 3], 0))
}

#[inline(never)]
pub fn decode_40(bytes: &[u8], tag: u64, limit: u64) -> Result<([u64; 5], usize), DecodeError> {
    if black_box(false) {
        panic!("{:?} {} {}", bytes, tag, limit);
    }
    if black_box(false) {
        return Err(DecodeError::V1);
    }
    Ok(([0; 5], 0))
}

#[inline(never)]
pub fn decode_160(bytes: &[u8], tag: u64, limit: u64) -> Result<(T160, usize), DecodeError> {
    if black_box(false) {
        panic!("{:?} {} {}", bytes, tag, limit);
    }
    if black_box(false) {
        return Err(DecodeError::V1);
    }
    Ok((T160::V1([0; 19]), 0))
}

