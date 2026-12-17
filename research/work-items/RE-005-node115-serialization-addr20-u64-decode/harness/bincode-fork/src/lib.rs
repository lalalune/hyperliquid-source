//! Comparison harness for node #115 `z_forks/bincode-fork` scalar and fixed-array codecs.
//! Derived from RE-005-node115-bincode-fork-cross-cgu-identity/verify.py. The only
//! semantic-shape change is that `invalid_varint_discriminant` is generic over the result.
#![forbid(unsafe_code)]

pub mod de;
pub mod enc;
pub use de::*;
pub use enc::*;

pub const SINGLE_BYTE_MAX: u8 = 250;
pub const U16_BYTE: u8 = 251;
pub const U32_BYTE: u8 = 252;
pub const U64_BYTE: u8 = 253;
pub const U128_BYTE: u8 = 254;

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum IntegerType {
    U8 = 0, U16 = 1, U32 = 2, U64 = 3, U128 = 4, Usize = 5,
    I8 = 6, I16 = 7, I32 = 8, I64 = 9, I128 = 10, Isize = 11,
    Reserved = 12,
}

#[derive(Debug)]
pub enum AllowedEnumVariants {
    Range { min: u32, max: u32 },
    Allowed(&'static [u32]),
}

#[non_exhaustive]
#[derive(Debug)]
pub enum DecodeError {
    UnexpectedEnd { additional: usize },
    InvalidBytesLength,
    LimitExceeded,
    InvalidIntegerType { expected: IntegerType, found: IntegerType },
    NonZeroTypeIsZero { non_zero_type: IntegerType },
    UnexpectedVariant { type_name: &'static str, allowed: &'static AllowedEnumVariants, found: u32 },
    Utf8 { inner: core::str::Utf8Error },
    InvalidCharEncoding([u8; 4]),
    InvalidBooleanValue(u8),
    ArrayLengthMismatch { required: usize, found: usize },
    OutsideUsizeRange(u64),
    EmptyEnum { type_name: &'static str },
    InvalidDuration { secs: i64, nanos: u32 },
    InvalidSystemTime { duration: core::time::Duration },
    CStringNulError { position: usize },
    Io { inner: std::io::Error, additional: usize },
    Other(&'static str),
    OtherString(String),
}

#[non_exhaustive]
#[derive(Debug)]
pub enum EncodeError {
    UnexpectedEnd,
    RefCellAlreadyBorrowed { inner: core::cell::BorrowError, type_name: &'static str },
    Other(&'static str),
    OtherString(String),
    InvalidPathCharacters,
    Io { inner: std::io::Error, index: usize },
    LockFailed { type_name: &'static str },
    InvalidSystemTime { inner: std::time::SystemTimeError, time: Box<std::time::SystemTime> },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Endian { Little, Big }

#[derive(Clone, Copy)]
pub struct Configuration {
    pub limit: Option<usize>,
}

impl Configuration {
    #[inline(always)]
    pub fn limit(&self) -> Option<usize> { self.limit }
}
