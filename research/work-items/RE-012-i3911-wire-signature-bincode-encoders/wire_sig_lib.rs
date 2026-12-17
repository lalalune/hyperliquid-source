//! Clean-room `#![forbid(unsafe_code)]` zero-dependency reconstruction of the
//! two uncompared Node #115 `bincode` `WireSignature` encoder FDEs:
//! - `0x2cd80f0..0x2cd8262` (370 B): `<(U256, U256, &u8) as Encode>::encode`
//! - `0x232d9e0..0x232dadb` (251 B): `<Vec<WireSignature> as Encode>::encode`
//!
//! Target binary: `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

#![forbid(unsafe_code)]

/// 8-variant `bincode-fork` `EncodeError` (`0..=7`, `Result<(), EncodeError>` `Ok` tag = 8).
#[derive(Debug)]
pub enum EncodeError {
    UnexpectedEnd,
    RefCellAlreadyBorrowed {
        inner: core::cell::BorrowError,
        type_name: &'static str,
    },
    Other(&'static str),
    OtherString(String),
    InvalidPathCharacters,
    Io {
        inner: std::io::Error,
        index: usize,
    },
    LockFailed {
        type_name: &'static str,
    },
    InvalidSystemTime {
        inner: std::time::SystemTimeError,
        time: Box<std::time::SystemTime>,
    },
}

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

impl Writer for Vec<u8> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

pub struct EncoderImpl<W: Writer, C> {
    pub writer: W,
    pub config: C,
}

pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
}

impl<W: Writer, C> Encoder for EncoderImpl<W, C> {
    type W = W;

    #[inline(always)]
    fn writer(&mut self) -> &mut Self::W {
        &mut self.writer
    }
}

/// Variable-length unsigned 64-bit integer encoder matching `0x2935e30`.
#[inline(never)]
pub fn varint_encode_u64<W: Writer>(
    writer: &mut W,
    big_endian: bool,
    val: u64,
) -> Result<(), EncodeError> {
    if val < 251 {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as u64 {
        writer.write(&[251])?;
        let n = val as u16;
        if big_endian {
            writer.write(&n.to_be_bytes())
        } else {
            writer.write(&n.to_le_bytes())
        }
    } else if val <= u32::MAX as u64 {
        writer.write(&[252])?;
        let n = val as u32;
        if big_endian {
            writer.write(&n.to_be_bytes())
        } else {
            writer.write(&n.to_le_bytes())
        }
    } else {
        writer.write(&[253])?;
        if big_endian {
            writer.write(&val.to_be_bytes())
        } else {
            writer.write(&val.to_le_bytes())
        }
    }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

impl Encode for u64 {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_u64(encoder.writer(), false, *self)
    }
}

impl Encode for usize {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_u64(encoder.writer(), false, *self as u64)
    }
}

impl Encode for u8 {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encoder.writer().write(&[*self])
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

impl<T: Encode, const N: usize> Encode for [T; N] {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        for item in self.iter() {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

impl<A: Encode, B: Encode, C: Encode> Encode for (A, B, C) {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.0.encode(encoder)?;
        self.1.encode(encoder)?;
        self.2.encode(encoder)?;
        Ok(())
    }
}

impl<T: Encode> Encode for Vec<T> {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.len().encode(encoder)?;
        for item in self.iter() {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Encode for U256 {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        self.0.encode(encoder)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireSignature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}

impl Encode for WireSignature {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let v = &self.v;
        (self.r, self.s, v).encode(encoder)
    }
}

pub type Cfg = Option<usize>;

#[inline(never)]
pub fn encode_sig_tuple(
    tuple: &(U256, U256, &u8),
    encoder: &mut EncoderImpl<Vec<u8>, Cfg>,
) -> Result<(), EncodeError> {
    tuple.encode(encoder)
}

#[inline(never)]
pub fn encode_sig_vec(
    sigs: &Vec<WireSignature>,
    encoder: &mut EncoderImpl<Vec<u8>, Cfg>,
) -> Result<(), EncodeError> {
    sigs.encode(encoder)
}

/// Preserves the generic `(elem_size, align)` ABI of `RawVecInner::do_reserve_and_handle`
/// (`0x231e050`) across ThinLTO by retaining a non-byte element `Vec::extend_from_slice` site.
pub fn append_u64(v: &mut Vec<u64>, s: &[u64]) {
    v.extend_from_slice(s);
}
