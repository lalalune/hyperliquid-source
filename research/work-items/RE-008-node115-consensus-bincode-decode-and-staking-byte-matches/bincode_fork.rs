#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room `bincode-fork` `Decode` core definitions for Linux x86-64 node #115.
//!
//! Zero external crates.io dependencies; compiled as `--crate-type=rlib` with
//! `-C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C lto=thin -C codegen-units=16`.

use std::hint::black_box;
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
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

impl Configuration {
    #[inline(always)]
    pub fn limit(&self) -> Option<usize> {
        self.limit
    }
}

pub trait Reader {
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError>;
    #[inline]
    fn peek_read(&mut self, _n: usize) -> Option<&[u8]> {
        None
    }
    #[inline]
    fn consume(&mut self, _n: usize) {}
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
        let (read_slice, remaining) = self.slice.split_at(bytes.len());
        bytes.copy_from_slice(read_slice);
        self.slice = remaining;
        Ok(())
    }

    #[inline]
    fn peek_read(&mut self, n: usize) -> Option<&[u8]> {
        self.slice.get(..n)
    }

    #[inline]
    fn consume(&mut self, n: usize) {
        self.slice = self.slice.get(n..).unwrap_or_default();
    }
}

pub struct DecoderImpl<R, C> {
    pub reader: R,
    pub config: C,
    pub bytes_read: usize,
}

impl<R: Reader> DecoderImpl<R, Configuration> {
    #[inline(always)]
    pub fn claim_bytes_read(&mut self, n: usize) -> Result<(), DecodeError> {
        if let Some(limit) = self.config.limit() {
            self.bytes_read = self
                .bytes_read
                .checked_add(n)
                .ok_or_else(|| DecodeError::LimitExceeded)?;
            if self.bytes_read > limit {
                return Err(DecodeError::LimitExceeded);
            }
        }
        Ok(())
    }
}

pub trait Decode: Sized {
    const OPT_NAME: &'static str = "";
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError>;
}

impl Decode for u8 {
    #[inline]
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(1)?;
        if let Some(buf) = decoder.reader.peek_read(1) {
            let byte = buf[0];
            decoder.reader.consume(1);
            Ok(byte)
        } else {
            let mut bytes = [0u8; 1];
            decoder.reader.read(&mut bytes)?;
            Ok(bytes[0])
        }
    }
}

#[inline]
pub fn decode_option_variant<R: Reader>(
    decoder: &mut DecoderImpl<R, Configuration>,
    type_name: &'static str,
) -> Result<Option<()>, DecodeError> {
    let is_some = u8::decode(decoder)?;
    match is_some {
        0 => Ok(None),
        1 => Ok(Some(())),
        x => Err(DecodeError::UnexpectedVariant {
            found: x as u32,
            allowed: &AllowedEnumVariants::Range { max: 1, min: 0 },
            type_name,
        }),
    }
}

impl<T: Decode> Decode for Option<T> {
    #[inline(never)]
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        match decode_option_variant(decoder, T::OPT_NAME)? {
            Some(_) => {
                let val = T::decode(decoder)?;
                Ok(Some(val))
            }
            None => Ok(None),
        }
    }
}

#[inline(never)]
pub fn decode_option_arc<T: Decode, R: Reader>(
    decoder: &mut DecoderImpl<R, Configuration>,
) -> Result<Option<Arc<T>>, DecodeError> {
    Ok(match decode_option_variant(decoder, T::OPT_NAME)? {
        Some(_) => Some(Arc::<T>::decode(decoder)?),
        None => None,
    })
}

impl<T: Decode> Decode for Arc<T> {
    const OPT_NAME: &'static str = T::OPT_NAME;

    #[inline]
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        let t = T::decode(decoder)?;
        Ok(Arc::new(t))
    }
}

#[inline(never)]
pub fn dec_u64x4<R: Reader>(
    d: &mut DecoderImpl<R, Configuration>,
) -> Result<[u64; 4], DecodeError> {
    black_box(d);
    black_box(Err(DecodeError::LimitExceeded))
}

impl Decode for [u64; 4] {
    #[inline(always)]
    fn decode<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        dec_u64x4(d)
    }
}
