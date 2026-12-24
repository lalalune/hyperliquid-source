//! Encoder traits, writers, and primitive/container implementations for node #115
//! `z_forks/bincode-fork` (`src/enc/write.rs` and varint writers at `0x5822850`/`0x5822910`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{CStr, CString};
use std::io::Write;
use std::num::{
    NonZeroI8, NonZeroI16, NonZeroI32, NonZeroI64, NonZeroI128, NonZeroIsize, NonZeroU8,
    NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128, NonZeroUsize,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::{Configuration, Endian, IntEncoding, Limit};
use crate::error::EncodeError;

/// Byte sink abstraction matching `bincode::enc::write::Writer`.
pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

impl<W: Writer + ?Sized> Writer for &mut W {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        (**self).write(bytes)
    }
}

/// Growable `Vec<u8>` writer matching `0x5822910`.
#[derive(Debug, Default)]
pub struct VecWriter {
    inner: Vec<u8>,
}

impl VecWriter {
    pub fn new() -> Self {
        Self { inner: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            inner: Vec::with_capacity(cap),
        }
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.inner
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }
}

#[cfg(not(feature = "node115-writers"))] impl Writer for VecWriter {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.inner
            .try_reserve(bytes.len())
            .map_err(|_| EncodeError::Other("allocation failed"))?;
        self.inner.extend_from_slice(bytes);
        Ok(())
    }
}

/// Fixed-capacity mutable slice writer.
pub struct SliceWriter<'a> {
    slice: &'a mut [u8],
    written: usize,
}

impl<'a> SliceWriter<'a> {
    pub fn new(slice: &'a mut [u8]) -> Self {
        Self { slice, written: 0 }
    }

    pub fn bytes_written(&self) -> usize {
        self.written
    }
}

impl Writer for SliceWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let end = self
            .written
            .checked_add(bytes.len())
            .ok_or(EncodeError::UnexpectedEnd)?;
        if end > self.slice.len() {
            return Err(EncodeError::UnexpectedEnd);
        }
        self.slice[self.written..end].copy_from_slice(bytes);
        self.written = end;
        Ok(())
    }
}

/// Size-counting writer matching `z_forks/bincode-fork/src/enc/write.rs:78:9` (`0x5822850`).
///
/// In node #115, `SizeWriter::write` adds each written chunk sequentially with
/// checked overflow; on a two-step varint (1-byte marker + N-byte payload),
/// a marker increment survives a later payload overflow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SizeWriter {
    pub bytes_written: u64,
}

impl SizeWriter {
    pub const fn new() -> Self {
        Self { bytes_written: 0 }
    }

    pub const fn with_initial(bytes_written: u64) -> Self {
        Self { bytes_written }
    }
}

#[cfg(not(feature = "node115-writers"))] impl Writer for SizeWriter {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let next = self
            .bytes_written
            .checked_add(bytes.len() as u64)
            .ok_or(EncodeError::Other("size overflow"))?;
        self.bytes_written = next;
        Ok(())
    }
}

// On the x86-64 greeting path the configuration is passed in two
// registers (0x232b86d). Both writers begin at +0x10. The public
// Configuration takes three words. Preserve all its combinations
// here. Only standard, unlimited (tag 0) is observed on this path.
#[derive(Clone, Copy)]
#[repr(u64)]
enum EncoderConfig {
    Varint,
    VarintLimited(u64),
    BigVarint,
    BigVarintLimited(u64),
    Fixed,
    FixedLimited(u64),
    BigFixed,
    BigFixedLimited(u64),
}

impl From<Configuration> for EncoderConfig {
    fn from(c: Configuration) -> Self {
        match (c.int_encoding, c.endian, c.limit) {
            (IntEncoding::Varint, Endian::Little, Limit::NoLimit) => Self::Varint,
            (IntEncoding::Varint, Endian::Little, Limit::Bytes(n)) => Self::VarintLimited(n),
            (IntEncoding::Varint, Endian::Big, Limit::NoLimit) => Self::BigVarint,
            (IntEncoding::Varint, Endian::Big, Limit::Bytes(n)) => Self::BigVarintLimited(n),
            (IntEncoding::Fixed, Endian::Little, Limit::NoLimit) => Self::Fixed,
            (IntEncoding::Fixed, Endian::Little, Limit::Bytes(n)) => Self::FixedLimited(n),
            (IntEncoding::Fixed, Endian::Big, Limit::NoLimit) => Self::BigFixed,
            (IntEncoding::Fixed, Endian::Big, Limit::Bytes(n)) => Self::BigFixedLimited(n),
        }
    }
}

impl EncoderConfig {
    fn endian(self) -> Endian {
        match self {
            Self::BigVarint
            | Self::BigVarintLimited(_)
            | Self::BigFixed
            | Self::BigFixedLimited(_) => Endian::Big,
            _ => Endian::Little,
        }
    }

    fn int_encoding(self) -> IntEncoding {
        match self {
            Self::Varint | Self::VarintLimited(_) | Self::BigVarint | Self::BigVarintLimited(_) => {
                IntEncoding::Varint
            }
            _ => IntEncoding::Fixed,
        }
    }

    fn limit(self) -> Limit {
        match self {
            Self::VarintLimited(n)
            | Self::BigVarintLimited(n)
            | Self::FixedLimited(n)
            | Self::BigFixedLimited(n) => Limit::Bytes(n),
            _ => Limit::NoLimit,
        }
    }
}

/// Encoder wrapping a `Writer` and `Configuration`.
pub struct EncoderImpl<W> {
    writer: W,
    config: EncoderConfig,
}

impl<W: Writer> EncoderImpl<W> {
    pub fn new(writer: W, config: Configuration) -> Self {
        Self {
            writer,
            config: config.into(),
        }
    }

    pub fn config(&self) -> Configuration {
        Configuration {
            limit: self.config.limit(),
            endian: self.config.endian(),
            int_encoding: self.config.int_encoding(),
        }
    }

    pub fn writer(&mut self) -> &mut W {
        &mut self.writer
    }

    pub fn into_writer(self) -> W {
        self.writer
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.writer.write(bytes)
    }

    pub fn write_u8(&mut self, v: u8) -> Result<(), EncodeError> {
        self.writer.write(&[v])
    }

    pub fn write_u16(&mut self, v: u16) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(u128::from(v)),
        }
    }

    pub fn write_u32(&mut self, v: u32) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(u128::from(v)),
        }
    }

    pub fn write_u64(&mut self, v: u64) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(u128::from(v)),
        }
    }

    pub fn write_u128(&mut self, v: u128) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(v),
        }
    }

    pub fn write_usize(&mut self, v: usize) -> Result<(), EncodeError> {
        self.write_u64(v as u64)
    }

    pub fn write_i8(&mut self, v: i8) -> Result<(), EncodeError> {
        self.write_u8(v as u8)
    }

    pub fn write_i16(&mut self, v: i16) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(u128::from(zigzag_i16(v))),
        }
    }

    pub fn write_i32(&mut self, v: i32) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(u128::from(zigzag_i32(v))),
        }
    }

    pub fn write_i64(&mut self, v: i64) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(u128::from(zigzag_i64(v))),
        }
    }

    pub fn write_i128(&mut self, v: i128) -> Result<(), EncodeError> {
        match self.config.int_encoding() {
            IntEncoding::Fixed => match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            },
            IntEncoding::Varint => self.write_varint_u128(zigzag_i128(v)),
        }
    }

    pub fn write_isize(&mut self, v: isize) -> Result<(), EncodeError> {
        self.write_i64(v as i64)
    }

    /// Minimal varint encoder matching node #115 `0x5822850` / `0x5822910`:
    /// emits marker first, then payload bytes in the configured endianness.
    fn write_varint_u128(&mut self, v: u128) -> Result<(), EncodeError> {
        if v < 251 {
            self.writer.write(&[v as u8])
        } else if v <= u128::from(u16::MAX) {
            self.writer.write(&[251])?;
            let n = v as u16;
            match self.config.endian() {
                Endian::Little => self.writer.write(&n.to_le_bytes()),
                Endian::Big => self.writer.write(&n.to_be_bytes()),
            }
        } else if v <= u128::from(u32::MAX) {
            self.writer.write(&[252])?;
            let n = v as u32;
            match self.config.endian() {
                Endian::Little => self.writer.write(&n.to_le_bytes()),
                Endian::Big => self.writer.write(&n.to_be_bytes()),
            }
        } else if v <= u128::from(u64::MAX) {
            self.writer.write(&[253])?;
            let n = v as u64;
            match self.config.endian() {
                Endian::Little => self.writer.write(&n.to_le_bytes()),
                Endian::Big => self.writer.write(&n.to_be_bytes()),
            }
        } else {
            self.writer.write(&[254])?;
            match self.config.endian() {
                Endian::Little => self.writer.write(&v.to_le_bytes()),
                Endian::Big => self.writer.write(&v.to_be_bytes()),
            }
        }
    }
}

#[inline]
pub const fn zigzag_i16(v: i16) -> u16 {
    ((v << 1) ^ (v >> 15)) as u16
}

#[inline]
pub const fn zigzag_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

#[inline]
pub const fn zigzag_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

#[inline]
pub const fn zigzag_i128(v: i128) -> u128 {
    ((v << 1) ^ (v >> 127)) as u128
}

/// Wire encoding trait mirroring `bincode::Encode`.
pub trait Encode {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError>;

    /// Write a fixed array without a length prefix. Byte arrays use one writer call.
    fn encode_array<W: Writer, const N: usize>(
        items: &[Self; N],
        encoder: &mut EncoderImpl<W>,
    ) -> Result<(), EncodeError>
    where
        Self: Sized,
    {
        for item in items {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

impl<T: Encode + ?Sized> Encode for &T {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

impl Encode for () {
    fn encode<W: Writer>(&self, _encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        Ok(())
    }
}

impl Encode for bool {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u8(u8::from(*self))
    }
}

impl Encode for u8 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u8(*self)
    }

    fn encode_array<W: Writer, const N: usize>(
        items: &[Self; N],
        encoder: &mut EncoderImpl<W>,
    ) -> Result<(), EncodeError> {
        // #115 0x24e896b checks the entire 20-byte address before advancing.
        encoder.write_bytes(items)
    }
}

impl Encode for u16 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u16(*self)
    }
}

impl Encode for u32 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u32(*self)
    }
}

impl Encode for u64 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u64(*self)
    }
}

impl Encode for u128 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u128(*self)
    }
}

impl Encode for usize {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_usize(*self)
    }
}

impl Encode for i8 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_i8(*self)
    }
}

impl Encode for i16 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_i16(*self)
    }
}

impl Encode for i32 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_i32(*self)
    }
}

impl Encode for i64 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_i64(*self)
    }
}

impl Encode for i128 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_i128(*self)
    }
}

impl Encode for isize {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_isize(*self)
    }
}

impl Encode for f32 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match encoder.config().endian {
            Endian::Little => encoder.write_bytes(&self.to_le_bytes()),
            Endian::Big => encoder.write_bytes(&self.to_be_bytes()),
        }
    }
}

impl Encode for f64 {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match encoder.config().endian {
            Endian::Little => encoder.write_bytes(&self.to_le_bytes()),
            Endian::Big => encoder.write_bytes(&self.to_be_bytes()),
        }
    }
}

impl Encode for char {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let mut buf = [0u8; 4];
        let encoded = self.encode_utf8(&mut buf);
        encoder.write_bytes(encoded.as_bytes())
    }
}

impl Encode for [u8] {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_usize(self.len())?;
        encoder.write_bytes(self)
    }
}

impl Encode for str {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.as_bytes().encode(encoder)
    }
}

impl Encode for String {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.as_str().encode(encoder)
    }
}

impl<T: Encode> Encode for Vec<T> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_usize(self.len())?;
        for item in self {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

// #115 0x24e8860 counts the logical sequence across the ring boundary.
// The length is encoded once, including when both slices are empty.
impl<T: Encode> Encode for VecDeque<T> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_usize(self.len())?;
        for item in self {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

impl<T: Encode, const N: usize> Encode for [T; N] {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        T::encode_array(self, encoder)
    }
}

impl<T: Encode> Encode for Option<T> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            None => encoder.write_u8(0),
            Some(v) => {
                encoder.write_u8(1)?;
                v.encode(encoder)
            }
        }
    }
}

impl<T: Encode, E: Encode> Encode for Result<T, E> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Ok(v) => {
                encoder.write_u32(0)?;
                v.encode(encoder)
            }
            Err(e) => {
                encoder.write_u32(1)?;
                e.encode(encoder)
            }
        }
    }
}

impl<T: Encode + ?Sized> Encode for Box<T> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

// The shared ABCI greeting at 0x232b889 feeds only the value to both
// encoding passes. The Arc header never appears on the wire.
impl<T: Encode + ?Sized> Encode for std::sync::Arc<T> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}

impl<K: Encode, V: Encode> Encode for BTreeMap<K, V> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_usize(self.len())?;
        for (k, v) in self {
            k.encode(encoder)?;
            v.encode(encoder)?;
        }
        Ok(())
    }
}

impl<T: Encode> Encode for BTreeSet<T> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_usize(self.len())?;
        for item in self {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

impl Encode for Duration {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.as_secs().encode(encoder)?;
        self.subsec_nanos().encode(encoder)
    }
}

impl<A: Encode, B: Encode> Encode for (A, B) {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.0.encode(encoder)?;
        self.1.encode(encoder)
    }
}

impl<A: Encode, B: Encode, C: Encode> Encode for (A, B, C) {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.0.encode(encoder)?;
        self.1.encode(encoder)?;
        self.2.encode(encoder)
    }
}

/// Byte vector wrapper that encodes/decodes via the Hyperliquid fork's
/// `InvalidBytesLength` pre-allocation check (`0x5821b64..0x5821b75`).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ByteVec(pub Vec<u8>);

impl Encode for ByteVec {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.0.as_slice().encode(encoder)
    }
}

/// Streaming `std::io::Write` adapter matching `bincode::enc::write::IoWriter`.
pub struct IoWriter<W> {
    inner: W,
    bytes_written: usize,
}

impl<W> IoWriter<W> {
    pub const fn new(inner: W) -> Self {
        Self {
            inner,
            bytes_written: 0,
        }
    }

    pub const fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Writer for IoWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        // Track each accepted chunk as it lands: `write_all` hides how much
        // of `bytes` was written before an error, so the error index and
        // `bytes_written` would under-report a partial write. `Interrupted`
        // is retried and a zero write is `WriteZero`, matching `write_all`.
        let mut offset = 0usize;
        while offset < bytes.len() {
            match self.inner.write(&bytes[offset..]) {
                Ok(0) => {
                    return Err(EncodeError::Io {
                        inner: std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "failed to write whole buffer",
                        ),
                        index: self.bytes_written,
                    });
                }
                Ok(n) => {
                    let n = n.min(bytes.len() - offset);
                    offset += n;
                    self.bytes_written = self.bytes_written.saturating_add(n);
                }
                Err(inner) if inner.kind() == std::io::ErrorKind::Interrupted => {}
                Err(inner) => {
                    return Err(EncodeError::Io {
                        inner,
                        index: self.bytes_written,
                    });
                }
            }
        }
        Ok(())
    }
}

macro_rules! impl_encode_nonzero {
    ($nz:ty) => {
        impl Encode for $nz {
            fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
                self.get().encode(encoder)
            }
        }
    };
}

impl_encode_nonzero!(NonZeroU8);
impl_encode_nonzero!(NonZeroU16);
impl_encode_nonzero!(NonZeroU32);
impl_encode_nonzero!(NonZeroU64);
impl_encode_nonzero!(NonZeroU128);
impl_encode_nonzero!(NonZeroUsize);
impl_encode_nonzero!(NonZeroI8);
impl_encode_nonzero!(NonZeroI16);
impl_encode_nonzero!(NonZeroI32);
impl_encode_nonzero!(NonZeroI64);
impl_encode_nonzero!(NonZeroI128);
impl_encode_nonzero!(NonZeroIsize);

impl Encode for CStr {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.to_bytes().encode(encoder)
    }
}

impl Encode for CString {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.as_bytes().encode(encoder)
    }
}

impl Encode for SystemTime {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let duration = self
            .duration_since(UNIX_EPOCH)
            .map_err(|inner| EncodeError::InvalidSystemTime {
                inner,
                time: Box::new(*self),
            })?;
        duration.encode(encoder)
    }
}

/// Size the value, allocate the requested capacity and write it a second time.
/// The TCP greeting checks the result of each call independently.
#[inline]
pub fn encode_to_vec_sized<E: Encode>(
    value: &E,
    config: Configuration,
) -> Result<Vec<u8>, EncodeError> {
    encode_sized(value, config.into())
}

fn encode_sized<E: Encode>(value: &E, config: EncoderConfig) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut measure = EncoderImpl {
            writer: SizeWriter::new(),
            config,
        };
        value.encode(&mut measure)?;
        measure.into_writer().bytes_written
    };
    let mut encoder = EncoderImpl {
        writer: VecWriter::with_capacity(size as usize),
        config,
    };
    value.encode(&mut encoder)?;
    Ok(encoder.into_writer().into_inner())
}

#[cfg(all(test, target_arch = "x86_64", target_os = "linux"))]
#[test]
fn greeting_encoder_state_matches_both_passes() {
    use std::mem::{offset_of, size_of};

    // At 0x2cd6add the count is the third word. At 0x2cd6e29
    // and 0x5820459 the Vec starts at the same offset.
    type Sizing = EncoderImpl<SizeWriter>;
    type Writing = EncoderImpl<VecWriter>;
    assert_eq!(size_of::<EncoderConfig>(), 0x10);
    assert_eq!(offset_of!(Sizing, config), 0);
    assert_eq!(offset_of!(Sizing, writer), 0x10);
    assert_eq!(offset_of!(Writing, config), 0);
    assert_eq!(offset_of!(Writing, writer), 0x10);
    assert_eq!(size_of::<Sizing>(), 0x18);
    assert_eq!(size_of::<Writing>(), 0x28);
    for format in [crate::standard(), crate::legacy()] {
        for format in [format, format.with_big_endian()] {
            for config in [
                format,
                format.with_limit_bytes(0),
                format.with_limit_bytes(u64::MAX),
            ] {
                let mut encoder = Sizing::new(SizeWriter::new(), config);
                assert_eq!(encoder.config(), config);
                encoder.write_u32(0).unwrap();
                assert_eq!(
                    encoder.writer().bytes_written,
                    if config.int_encoding == IntEncoding::Varint {
                        1
                    } else {
                        4
                    }
                );
                assert_eq!(Writing::new(VecWriter::new(), config).config(), config);
            }
        }
    }
}

// #115 0x58241f0 uses the same request for the size and vector passes.
impl Encode for crate::de::GossipRpcRequest {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::ClientBlocks { first, second } => {
                encoder.write_u32(0)?;
                encoder.write_u64(*first)?;
                encoder.write_u64(*second)
            }
            Self::Peers => encoder.write_u32(1),
            Self::Status => encoder.write_u32(2),
        }
    }
}

// #115 0x5aa9710 / 0x5aa9850. The optional round is last on the wire.
impl Encode for crate::de::GossipStatusWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.fields.encode(encoder)?;
        self.round.encode(encoder)
    }
}

/// Borrowed response branches supported by both #115 writer passes.
#[derive(Clone, Copy)]
pub enum GossipResponseRef<'a> {
    ClientBlocks(&'a [crate::de::ClientWire]),
    ClientBlocksError(&'a crate::de::ClientBlocksErrorWire),
    Addresses(&'a crate::peers::PeerSet),
    Status(Option<&'a crate::de::GossipStatusWire>),
}

impl Encode for GossipResponseRef<'_> {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::ClientBlocks(rows) => {
                encoder.write_u32(0)?;
                encoder.write_u32(0)?;
                encoder.write_usize(rows.len())?;
                for row in *rows {
                    row.encode(encoder)?;
                }
                Ok(())
            }
            Self::ClientBlocksError(error) => {
                use crate::de::ClientBlocksErrorWire::{Pair, Unit};

                // Tables 0x939ef0 and 0x939f0c agree. Reject shapes that
                // cannot represent a target variant before writing the prefix.
                let (tag, fields) = match error {
                    Unit(tag @ (0 | 2..=4)) => (*tag, None),
                    Pair {
                        index: tag @ (1 | 5 | 6),
                        fields,
                    } => (*tag, Some(fields)),
                    _ => return Err(EncodeError::Other("invalid ClientBlocksError shape")),
                };
                encoder.write_u32(0)?;
                encoder.write_u32(1)?;
                encoder.write_u32(tag)?;
                if let Some(fields) = fields {
                    fields.encode(encoder)?;
                }
                Ok(())
            }
            Self::Addresses(peers) => {
                encoder.write_u32(1)?;
                peers.encode(encoder)
            }
            Self::Status(status) => {
                encoder.write_u32(2)?;
                status.encode(encoder)
            }
        }
    }
}

// #115 0x5aaa630 and the inline tree row at 0x5200688.
impl Encode for crate::peers::Peer {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u32(0)?;
        // The sizing pass checks room for the entire key before adding four.
        encoder.write_bytes(&self.key)?;
        self.flag.encode(encoder)?;
        encoder.write_u64(self.value)
    }
}

impl Encode for crate::peers::PeerSet {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Small(rows) => {
                encoder.write_usize(rows.len())?;
                for row in rows {
                    row.encode(encoder)?;
                }
            }
            Self::Tree(rows) => {
                encoder.write_usize(rows.len())?;
                for (&key, &(value, flag)) in rows {
                    crate::peers::Peer { key, value, flag }.encode(encoder)?;
                }
            }
        }
        Ok(())
    }
}

// #115 0x5b56e10 / 0x5b56f70. Vec supplies the outer count.
impl Encode for node115_attachment_reader::Attachment {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_bytes(&self.id)?;
        self.bytes.as_ref().encode(encoder)
    }
}

// #115 0x59681d0 dereferences the recovery byte after eight compact words.
impl Encode for crate::de::BlockSignature {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.limbs.encode(encoder)?;
        encoder.write_u8(self.recovery)
    }
}

// Votes are already in traversal order in these wire projections. The
// fixed digest and signer each take one checked step in the sizing pass.
impl Encode for crate::de::QuorumWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.fields.encode(encoder)?;
        encoder.write_bytes(&self.hash)?;
        encoder.write_usize(self.votes.len())?;
        for (signer, signature) in &self.votes {
            encoder.write_bytes(signer)?;
            signature.encode(encoder)?;
        }
        Ok(())
    }
}

impl Encode for crate::de::TimeoutWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_u64(self.field)?;
        self.quorum.encode(encoder)?;
        encoder.write_usize(self.votes.len())?;
        for (signer, value, signature) in &self.votes {
            encoder.write_bytes(signer)?;
            encoder.write_u64(*value)?;
            signature.encode(encoder)?;
        }
        Ok(())
    }
}

// #115 0x5967060 and 0x5967290 use a compact variant, then a raw
// presence byte for the trailing quorum only on the timeout arm.
impl Encode for crate::de::BlockParentWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Quorum(quorum) => {
                encoder.write_u32(0)?;
                quorum.encode(encoder)
            }
            Self::Timeout { certificate, extra } => {
                encoder.write_u32(1)?;
                certificate.encode(encoder)?;
                extra.encode(encoder)
            }
        }
    }
}

// #115 0x4ecaba0 / 0x4ecacb0. Use the admitted calendar word directly.
// Euclidean division counts complete Gregorian cycles even before year one.
fn header_seconds(packed_date: u32, second_of_day: u32) -> i64 {
    let years = i64::from((packed_date as i32) >> 13) - 1;
    let ordinal = i64::from((packed_date >> 4) & 511);
    let days =
        365 * years + years.div_euclid(4) - years.div_euclid(100) + years.div_euclid(400) + ordinal;
    (days - 719_163) * 86_400 + i64::from(second_of_day)
}

impl Encode for crate::de::BlockHeaderWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        encoder.write_bytes(&self.address)?;
        encoder.write_usize(self.hashes.len())?;
        for hash in &self.hashes {
            encoder.write_bytes(hash)?;
        }
        encoder.write_i64(header_seconds(self.packed_date, self.second_of_day))?;
        encoder.write_u32(self.nanoseconds)?;
        self.parent.encode(encoder)
    }
}

impl Encode for crate::de::CommitProofWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.signature.encode(encoder)?;
        self.header.encode(encoder)?;
        self.quorum.encode(encoder)
    }
}

impl Encode for crate::de::BlockWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.signature.encode(encoder)?;
        self.header.encode(encoder)?;
        self.commit_proof.encode(encoder)
    }
}

// Unlike replay, the client row always includes the attachment count.
impl Encode for crate::de::ClientWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        self.block.encode(encoder)?;
        self.attachments.encode(encoder)
    }
}

impl Encode for crate::de::GossipResponse {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        let response = match self {
            Self::ClientBlocks(Ok(rows)) => GossipResponseRef::ClientBlocks(rows),
            Self::ClientBlocks(Err(error)) => GossipResponseRef::ClientBlocksError(error),
            Self::Addresses(peers) => GossipResponseRef::Addresses(peers),
            Self::Status(status) => GossipResponseRef::Status(status.as_ref()),
        };
        response.encode(encoder)
    }
}

/// Replay payload writer at #115 0x4fb5ce0, before transport framing.
impl Encode for crate::de::ReplayWire {
    fn encode<W: Writer>(&self, encoder: &mut EncoderImpl<W>) -> Result<(), EncodeError> {
        match self {
            Self::Block { block, attachments } => {
                encoder.write_u32(0)?;
                block.encode(encoder)?;
                attachments.encode(encoder)
            }
            Self::Tx(bytes) => {
                encoder.write_u32(1)?;
                bytes.as_slice().encode(encoder)
            }
        }
    }
}

// Writers as node #115 has them, behind the opt-in `node115-writers` feature. The
// default writers above stay as they are because existing packet rebuilds were
// matched against them. In #115 the counter is a plain checked `+=` that panics
// on overflow (0x5822850 calls core::num::overflow_panic::add at 0x58228fe;
// z_forks/bincode-fork/src/enc/write.rs:78:9), and Vec growth is infallible
// (0x2cd8270 calls RawVecInner::reserve::do_reserve_and_handle). Neither writer
// returns an EncodeError, and the strings "size overflow" and "allocation failed"
// do not occur in #115.
#[cfg(feature = "node115-writers")]
impl Writer for VecWriter {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.inner.extend_from_slice(bytes);
        Ok(())
    }
}

#[cfg(feature = "node115-writers")]
impl Writer for SizeWriter {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        // Keep the #115 carry check even in a caller's unchecked release profile.
        self.bytes_written = self.bytes_written.strict_add(bytes.len() as u64);
        Ok(())
    }
}

/// Two-pass encoding of a value passed by value, usually a reference, so that
/// `value.encode` borrows the callee copy. #115 0x232b9b0 (`&TcpGreeting`)
/// spills the incoming pointer and passes the slot to the out-of-line
/// `<&T as Encode>::encode` 0x2cd8270; `encode_to_vec_sized` takes `&E` instead.
#[inline]
pub fn encode_to_vec_sized_value<E: Encode>(
    value: E,
    config: Configuration,
) -> Result<Vec<u8>, EncodeError> {
    encode_sized_value(value, config.into())
}

fn encode_sized_value<E: Encode>(value: E, config: EncoderConfig) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut measure = EncoderImpl {
            writer: SizeWriter::new(),
            config,
        };
        value.encode(&mut measure)?;
        measure.into_writer().bytes_written
    };
    let mut encoder = EncoderImpl {
        writer: VecWriter::with_capacity(size as usize),
        config,
    };
    value.encode(&mut encoder)?;
    Ok(encoder.into_writer().into_inner())
}
