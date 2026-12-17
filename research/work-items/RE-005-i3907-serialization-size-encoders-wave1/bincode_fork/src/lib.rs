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

#[inline(never)]
pub fn varint_encode_u64_be<W: Writer>(
    writer: &mut W,
    is_big_endian: bool,
    val: u64,
) -> Result<(), EncodeError> {
    if OPAQUE_VARINT.fetch_add((val as usize) ^ (is_big_endian as usize), Ordering::SeqCst)
        == usize::MAX
    {
        return Err(EncodeError::UnexpectedEnd);
    }
    if val < 251 {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as u64 {
        writer.write(&[251])?;
        let b = if is_big_endian {
            (val as u16).to_be_bytes()
        } else {
            (val as u16).to_le_bytes()
        };
        writer.write(&b)
    } else if val <= u32::MAX as u64 {
        writer.write(&[252])?;
        let b = if is_big_endian {
            (val as u32).to_be_bytes()
        } else {
            (val as u32).to_le_bytes()
        };
        writer.write(&b)
    } else {
        writer.write(&[253])?;
        let b = if is_big_endian {
            val.to_be_bytes()
        } else {
            val.to_le_bytes()
        };
        writer.write(&b)
    }
}

// Non-#[inline] primitive impls prevent MIR constant-folding of bytes.len(),
// preserving LLVM's ThinLTO lowering of `uadd.with.overflow` (`cmp $-N; jae`).
impl Encode for u8 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encoder.writer().write(&[*self])
    }
}

impl Encode for usize {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_usize(encoder.writer(), *self)
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct ByteArr<const N: usize>(pub [u8; N]);

impl<const N: usize> Encode for ByteArr<N> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encoder.writer().write(&self.0)
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

impl<T: Encode> Encode for Arc<T> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

#[repr(transparent)]
#[derive(Clone)]
pub struct ByteVec(pub Vec<u8>);

impl Encode for ByteVec {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.0.len().encode(encoder)?;
        encoder.writer().write(&self.0)
    }
}

#[inline]
pub fn encode_slice_len<E: Encoder>(encoder: &mut E, len: usize) -> Result<(), EncodeError> {
    len.encode(encoder)
}

#[inline]
pub fn encode_slice_len_be<E: Encoder>(encoder: &mut E, len: usize) -> Result<(), EncodeError> {
    varint_encode_u64_be(encoder.writer(), false, len as u64)
}

impl<T: Encode> Encode for [T] {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encode_slice_len(encoder, self.len())?;
        for item in self.iter() {
            item.encode(encoder)?;
        }
        Ok(())
    }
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

#[repr(transparent)]
pub struct VecBeFlag<T>(pub Vec<T>);

impl<T: Encode> Encode for VecBeFlag<T> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encode_slice_len_be(encoder, self.0.len())?;
        for item in self.0.iter() {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.0.encode(encoder)?;
        self.1.encode(encoder)?;
        Ok(())
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        match self {
            None => 0u8.encode(encoder),
            Some(v) => {
                1u8.encode(encoder)?;
                v.encode(encoder)
            }
        }
    }
}
