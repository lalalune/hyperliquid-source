#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Independent clean-room `bincode_fork` decode primitives for Linux x86-64 node #115.
//!
//! Zero external crates.io dependencies.

use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IntegerType {
    U8 = 0,
    U16 = 1,
    U32 = 2,
    U64 = 3,
    U128 = 4,
    Usize = 5,
    I8 = 6,
    I16 = 7,
    I32 = 8,
    I64 = 9,
    I128 = 10,
    Isize = 11,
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
    UnexpectedVariant {
        type_name: &'static str,
        allowed: &'static AllowedEnumVariants,
        found: u32,
    },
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

#[derive(Clone, Copy)]
pub struct Configuration {
    pub limit: Option<usize>,
}

pub trait Reader {
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError>;
}

pub struct SliceReader<'storage> {
    pub slice: &'storage [u8],
}

impl<'storage> Reader for SliceReader<'storage> {
    #[inline(always)]
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError> {
        if bytes.len() > self.slice.len() {
            return Err(DecodeError::UnexpectedEnd {
                additional: bytes.len() - self.slice.len(),
            });
        }
        let (a, b) = self.slice.split_at(bytes.len());
        bytes.copy_from_slice(a);
        self.slice = b;
        Ok(())
    }
}

pub struct DecoderImpl<R, C> {
    pub reader: R,
    pub config: C,
    pub bytes_read: usize,
}

pub trait Decode: Sized {
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError>;
}

impl Decode for u64 {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        let mut buf = [0u8; 8];
        d.reader.read(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }
}

impl Decode for [u8; 32] {
    #[inline(never)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        let mut buf = [0u8; 32];
        d.reader.read(&mut buf)?;
        Ok(buf)
    }
}

impl<A: Decode, B: Decode> Decode for (A, B) {
    #[inline]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok((A::decode(d)?, B::decode(d)?))
    }
}

impl<T: Decode> Decode for Arc<T> {
    #[inline]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        Ok(Arc::new(T::decode(d)?))
    }
}
