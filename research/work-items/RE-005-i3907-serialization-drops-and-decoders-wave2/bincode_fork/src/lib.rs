#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

static OPAQUE_VARINT: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
pub enum EncodeError {
    UnexpectedEnd,
    LimitExceeded,
    Io { inner: usize, index: usize },
    InvalidCharEncoding,
    Other(&'static str),
    OtherString(String),
    ArrayLengthMismatch { required: usize, found: usize },
    Serde(String),
}

#[derive(Debug)]
#[allow(dead_code)]
pub enum DecodeError {
    UnexpectedEnd { additional: usize },
    LimitExceeded,
    InvalidIntegerType { expected: u8, found: u8 },
    NonZeroTypeIsZero,
    UnexpectedVariant { type_name: &'static str, found: u32 },
    Utf8 { inner: core::str::Utf8Error },
    InvalidCharEncoding([u8; 4]),
    InvalidBooleanValue(u8),
    ArrayLengthMismatch { required: usize, found: usize },
    OutsideUsizeRange(u64),
    EmptyEnum { type_name: &'static str },
    InvalidDuration { secs: u64, nanos: u32 },
    InvalidSystemTime { secs: u64, nanos: u32 },
    CStringNulError { position: usize },
    Io { inner: u64, additional: usize },
    Other(&'static str),
    OtherString(String),
    Serde(String),
}

const _: () = assert!(core::mem::size_of::<DecodeError>() == 32);

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

pub struct SizeWriter {
    pub bytes_written: usize,
}

impl SizeWriter {
    pub const fn new() -> Self {
        Self { bytes_written: 0 }
    }
}

impl Default for SizeWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer for SizeWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Configuration {
    pub a: u64,
    pub b: u64,
}

pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
    fn config(&self) -> &Configuration;
}

pub struct EncoderImpl<W: Writer, C> {
    pub config: C,
    pub writer: W,
}

impl<W: Writer> EncoderImpl<W, Configuration> {
    pub const fn new(writer: W, config: Configuration) -> Self {
        Self { config, writer }
    }
}

impl<W: Writer> Encoder for EncoderImpl<W, Configuration> {
    type W = W;

    #[inline]
    fn writer(&mut self) -> &mut W {
        &mut self.writer
    }

    #[inline]
    fn config(&self) -> &Configuration {
        &self.config
    }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

#[inline(never)]
pub fn varint_encode_usize<W: Writer>(writer: &mut W, val: usize) -> Result<(), EncodeError> {
    let writer = core::hint::black_box(writer);
    let val = core::hint::black_box(val);
    if OPAQUE_VARINT.fetch_add(val, Ordering::SeqCst) == usize::MAX {
        return Err(EncodeError::LimitExceeded);
    }
    if val < 251 {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as usize {
        writer.write(&[251])?;
        writer.write(&(val as u16).to_le_bytes())
    } else if val <= u32::MAX as usize {
        writer.write(&[252])?;
        writer.write(&(val as u32).to_le_bytes())
    } else {
        writer.write(&[253])?;
        writer.write(&(val as u64).to_le_bytes())
    }
}

impl Encode for usize {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_usize(encoder.writer(), *self)
    }
}

#[inline]
pub fn encode_slice_len<E: Encoder>(encoder: &mut E, len: usize) -> Result<(), EncodeError> {
    len.encode(encoder)
}

impl<T: Encode> Encode for Vec<T> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encode_slice_len(encoder, self.len())?;
        for item in self.iter() {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

impl<T: Encode> Encode for Arc<T> {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

pub fn keep_arc_drop_slow_external(a: Arc<Box<dyn Send + Sync>>) {
    core::hint::black_box(a);
}
