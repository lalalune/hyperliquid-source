//! Node #115 bincode-fork container codecs: independent Rust reconstruction.
//!
//! Target: Linux x86-64 `hl-node` #115,
//! SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! The scalar part of this file (errors, configuration, writers, readers, varint
//! codecs and the fixed-array helpers) is the MIT reconstruction first recorded in
//! `research/work-items/RE-005-node115-bincode-fork-cross-cgu-identity/verify.py`.
//! It is kept verbatim so that the scalar bodies it already reproduces stay
//! reproducible from this crate. The container section at the end is new: it
//! recovers the length-prefixed `Vec<T>` decoder from the #115 bodies listed in
//! `research/work-items/RE-005-node115-bincode-vec-decode`.
//!
//! Nothing here executes or links the captured binary.
#![forbid(unsafe_code)]
// Compiled-body identity with #115 was established with the source forms below.
// Rewrites that clippy suggests change the generated code; rerun the comparison
// in research/work-items/RE-005-node115-bincode-vec-decode before accepting one.
#![allow(clippy::unnecessary_lazy_evaluations)]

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

pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
}

pub struct SizeWriter {
    pub bytes_written: usize,
}

impl Writer for SizeWriter {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.bytes_written += bytes.len();
        Ok(())
    }
}

impl<T: Writer> Writer for &mut T {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        (**self).write(bytes)
    }
}

pub struct VecWriter {
    pub inner: Vec<u8>,
}

impl Writer for VecWriter {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.inner.extend_from_slice(bytes);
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
    #[inline]
    fn writer(&mut self) -> &mut Self::W { &mut self.writer }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

pub const SINGLE_BYTE_MAX: u8 = 250;
pub const U16_BYTE: u8 = 251;
pub const U32_BYTE: u8 = 252;
pub const U64_BYTE: u8 = 253;
pub const U128_BYTE: u8 = 254;

#[inline]
pub fn varint_encode_u32<W: Writer>(writer: &mut W, endian: Endian, val: u32) -> Result<(), EncodeError> {
    if val <= SINGLE_BYTE_MAX as _ {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as _ {
        writer.write(&[U16_BYTE])?;
        match endian {
            Endian::Big => writer.write(&(val as u16).to_be_bytes()),
            Endian::Little => writer.write(&(val as u16).to_le_bytes()),
        }
    } else {
        writer.write(&[U32_BYTE])?;
        match endian {
            Endian::Big => writer.write(&val.to_be_bytes()),
            Endian::Little => writer.write(&val.to_le_bytes()),
        }
    }
}

#[inline(never)]
pub fn varint_encode_u64<W: Writer>(writer: &mut W, endian: Endian, val: u64) -> Result<(), EncodeError> {
    if val <= SINGLE_BYTE_MAX as _ {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as _ {
        writer.write(&[U16_BYTE])?;
        match endian {
            Endian::Big => writer.write(&(val as u16).to_be_bytes()),
            Endian::Little => writer.write(&(val as u16).to_le_bytes()),
        }
    } else if val <= u32::MAX as _ {
        writer.write(&[U32_BYTE])?;
        match endian {
            Endian::Big => writer.write(&(val as u32).to_be_bytes()),
            Endian::Little => writer.write(&(val as u32).to_le_bytes()),
        }
    } else {
        writer.write(&[U64_BYTE])?;
        match endian {
            Endian::Big => writer.write(&val.to_be_bytes()),
            Endian::Little => writer.write(&val.to_le_bytes()),
        }
    }
}

#[inline(never)]
pub fn varint_encode_usize<W: Writer>(writer: &mut W, endian: Endian, val: usize) -> Result<(), EncodeError> {
    varint_encode_u64(writer, endian, val as u64)
}

impl Encode for u32 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_u32(encoder.writer(), Endian::Little, *self)
    }
}

impl Encode for u64 {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_u64(encoder.writer(), Endian::Little, *self)
    }
}

impl<T: Encode, const N: usize> Encode for [T; N] {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        for item in self.iter() {
            item.encode(encoder)?;
        }
        Ok(())
    }
}

#[inline(never)]
pub fn encode_u8_array<const N: usize, E: Encoder>(arr: &[u8; N], encoder: &mut E) -> Result<(), EncodeError> {
    encoder.writer().write(arr)
}

pub trait Reader {
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError>;
    #[inline] fn peek_read(&mut self, _n: usize) -> Option<&[u8]> { None }
    #[inline] fn consume(&mut self, _n: usize) {}
}

pub struct SliceReader<'storage> {
    pub slice: &'storage [u8],
}

impl<'storage> Reader for SliceReader<'storage> {
    #[inline(always)]
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError> {
        if bytes.len() > self.slice.len() {
            return Err(DecodeError::UnexpectedEnd { additional: bytes.len() - self.slice.len() });
        }
        let (read_slice, remaining) = self.slice.split_at(bytes.len());
        bytes.copy_from_slice(read_slice);
        self.slice = remaining;
        Ok(())
    }
    #[inline] fn peek_read(&mut self, n: usize) -> Option<&[u8]> { self.slice.get(..n) }
    #[inline] fn consume(&mut self, n: usize) { self.slice = self.slice.get(n..).unwrap_or_default(); }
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
            self.bytes_read = self.bytes_read.checked_add(n).ok_or_else(|| DecodeError::LimitExceeded)?;
            if self.bytes_read > limit {
                return Err(DecodeError::LimitExceeded);
            }
        }
        Ok(())
    }
}

#[cold] #[inline(never)]
pub fn invalid_varint_discriminant(expected: IntegerType, found: IntegerType) -> DecodeError {
    DecodeError::InvalidIntegerType { expected, found }
}

#[cold] #[inline(never)]
pub fn varint_decode_u32_slow<R: Reader>(reader: &mut R, endian: Endian) -> Result<u32, DecodeError> {
    let mut bytes = [0u8; 4];
    reader.read(&mut bytes[..1])?;
    match bytes[0] {
        byte @ 0..=SINGLE_BYTE_MAX => Ok(byte as u32),
        U16_BYTE => {
            reader.read(&mut bytes[..2])?;
            Ok(match endian { Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]), Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]) } as u32)
        }
        U32_BYTE => {
            reader.read(&mut bytes)?;
            Ok(match endian { Endian::Little => u32::from_le_bytes(bytes), Endian::Big => u32::from_be_bytes(bytes) })
        }
        U64_BYTE => Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::U64)),
        U128_BYTE => Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::U128)),
        _ => Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::Reserved)),
    }
}

#[cold] #[inline(never)]
pub fn varint_decode_u64_slow<R: Reader>(reader: &mut R, endian: Endian) -> Result<u64, DecodeError> {
    let mut bytes = [0u8; 8];
    reader.read(&mut bytes[..1])?;
    match bytes[0] {
        byte @ 0..=SINGLE_BYTE_MAX => Ok(byte as u64),
        U16_BYTE => {
            reader.read(&mut bytes[..2])?;
            Ok(match endian { Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]), Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]) } as u64)
        }
        U32_BYTE => {
            reader.read(&mut bytes[..4])?;
            Ok(match endian { Endian::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]), Endian::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) } as u64)
        }
        U64_BYTE => {
            reader.read(&mut bytes)?;
            Ok(match endian { Endian::Little => u64::from_le_bytes(bytes), Endian::Big => u64::from_be_bytes(bytes) })
        }
        U128_BYTE => Err(invalid_varint_discriminant(IntegerType::U64, IntegerType::U128)),
        _ => Err(invalid_varint_discriminant(IntegerType::U64, IntegerType::Reserved)),
    }
}

#[cold] #[inline(never)]
pub fn varint_decode_usize_slow<R: Reader>(reader: &mut R, endian: Endian) -> Result<usize, DecodeError> {
    let mut bytes = [0u8; 8];
    reader.read(&mut bytes[..1])?;
    match bytes[0] {
        byte @ 0..=SINGLE_BYTE_MAX => Ok(byte as usize),
        U16_BYTE => {
            reader.read(&mut bytes[..2])?;
            Ok(match endian { Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]), Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]) } as usize)
        }
        U32_BYTE => {
            reader.read(&mut bytes[..4])?;
            Ok(match endian { Endian::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]), Endian::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) } as usize)
        }
        U64_BYTE => {
            reader.read(&mut bytes)?;
            Ok(match endian { Endian::Little => u64::from_le_bytes(bytes), Endian::Big => u64::from_be_bytes(bytes) } as usize)
        }
        U128_BYTE => Err(invalid_varint_discriminant(IntegerType::Usize, IntegerType::U128)),
        _ => Err(invalid_varint_discriminant(IntegerType::Usize, IntegerType::Reserved)),
    }
}

pub trait Decode: Sized {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError>;
}

impl Decode for u8 {
    #[inline(never)]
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

impl Decode for u32 {
    #[inline(never)]
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(4)?;
        if let Some(bytes) = decoder.reader.peek_read(5) {
            let (val, len) = match bytes[0] {
                byte @ 0..=SINGLE_BYTE_MAX => (byte as u32, 1),
                U16_BYTE => (u16::from_le_bytes([bytes[1], bytes[2]]) as u32, 3),
                U32_BYTE => (u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]), 5),
                U64_BYTE => return Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::U64)),
                U128_BYTE => return Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::U128)),
                _ => return Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::Reserved)),
            };
            decoder.reader.consume(len);
            Ok(val)
        } else {
            varint_decode_u32_slow(&mut decoder.reader, Endian::Little)
        }
    }
}

impl Decode for u64 {
    #[inline(never)]
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(8)?;
        if let Some(bytes) = decoder.reader.peek_read(9) {
            let (val, len) = match bytes[0] {
                byte @ 0..=SINGLE_BYTE_MAX => (byte as u64, 1),
                U16_BYTE => (u16::from_le_bytes([bytes[1], bytes[2]]) as u64, 3),
                U32_BYTE => (u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as u64, 5),
                U64_BYTE => (u64::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8]]), 9),
                // Upstream bincode 2.0.1 copy-paste fingerprint (passes IntegerType::U32 here!)
                U128_BYTE => return Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::U128)),
                _ => return Err(invalid_varint_discriminant(IntegerType::U32, IntegerType::Reserved)),
            };
            decoder.reader.consume(len);
            Ok(val)
        } else {
            varint_decode_u64_slow(&mut decoder.reader, Endian::Little)
        }
    }
}

impl Decode for usize {
    #[inline(never)]
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(8)?;
        if let Some(bytes) = decoder.reader.peek_read(9) {
            let (val, len) = match bytes[0] {
                byte @ 0..=SINGLE_BYTE_MAX => (byte as usize, 1),
                U16_BYTE => (u16::from_le_bytes([bytes[1], bytes[2]]) as usize, 3),
                U32_BYTE => (u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize, 5),
                U64_BYTE => (u64::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8]]) as usize, 9),
                U128_BYTE => return Err(invalid_varint_discriminant(IntegerType::Usize, IntegerType::U128)),
                _ => return Err(invalid_varint_discriminant(IntegerType::Usize, IntegerType::Reserved)),
            };
            decoder.reader.consume(len);
            Ok(val)
        } else {
            varint_decode_usize_slow(&mut decoder.reader, Endian::Little)
        }
    }
}

#[inline(never)]
pub fn decode_u8_array<const N: usize, R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<[u8; N], DecodeError> {
    decoder.claim_bytes_read(N)?;
    let mut buf = [0u8; N];
    decoder.reader.read(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Container section (RE-005-node115-bincode-vec-decode)
// ---------------------------------------------------------------------------

/// Upper bound, in bytes, on what a length prefix may reserve before any element
/// has been decoded. Every #115 `Vec<T>` decoder compares the decoded length with
/// `0x100000 / size_of::<T>()` (0x8000 for 32-byte elements, 0xaaaa for 24,
/// 0x38e3 for 72, 0x2aaa for 96, 0x2762 for 104).
pub const MAX_PREALLOCATION_BYTES: usize = 1 << 20;

impl<R: Reader> DecoderImpl<R, Configuration> {
    /// Charge `len * size_of::<T>()` against the limit before a container is read.
    ///
    /// Recovered order (#115 `0x232c3ef..0x232c418`): no limit means no charge;
    /// a product that overflows `usize` is `LimitExceeded` without a write; a sum
    /// that overflows is `LimitExceeded` without a write; otherwise the sum is
    /// stored first and only then compared with the limit. The presence test and
    /// the binding of the limit are written separately because that is the form
    /// whose compiled body equals #115 (tag compared with zero, limit loaded
    /// before the store); the single `if let` form differs in three bytes.
    #[inline(always)]
    pub fn claim_container_read<T>(&mut self, len: usize) -> Result<(), DecodeError> {
        if self.config.limit().is_some() {
            if let Some(limit) = self.config.limit() {
                match len.checked_mul(core::mem::size_of::<T>()) {
                    Some(val) => {
                        self.bytes_read = self
                            .bytes_read
                            .checked_add(val)
                            .ok_or_else(|| DecodeError::LimitExceeded)?;
                        if self.bytes_read > limit {
                            Err(DecodeError::LimitExceeded)
                        } else {
                            Ok(())
                        }
                    }
                    None => Err(DecodeError::LimitExceeded),
                }
            } else {
                Ok(())
            }
        } else {
            Ok(())
        }
    }

    /// Return `n` pre-charged bytes before one element is decoded. The element
    /// decoder charges its own bytes again. #115 panics on underflow with the
    /// location `z_forks/bincode-fork/src/de/decoder.rs:93:13`.
    #[inline(always)]
    pub fn unclaim_bytes_read(&mut self, n: usize) {
        if self.config.limit().is_some() {
            self.bytes_read -= n;
        }
    }
}

/// Length prefix of a slice or vector: one unsigned varint.
#[inline(always)]
pub fn decode_slice_len<R: Reader>(
    decoder: &mut DecoderImpl<R, Configuration>,
) -> Result<usize, DecodeError> {
    let v = u64::decode(decoder)?;
    Ok(v as usize)
}

/// Element decoder as the #115 bodies receive it: an indirect call target in
/// the third argument register.
pub type ElementDecoder<T, R> =
    fn(&mut DecoderImpl<R, Configuration>) -> Result<T, DecodeError>;

/// Length-prefixed `Vec<T>` decoder.
///
/// The capacity reserved up front is `min(len, MAX_PREALLOCATION_BYTES / size_of::<T>())`,
/// so a hostile prefix cannot reserve more than 1 MiB; the vector then grows
/// while elements arrive. The first element error is returned unchanged and the
/// partial vector is dropped.
#[inline(never)]
pub fn decode_vec_with<T, R: Reader>(
    decoder: &mut DecoderImpl<R, Configuration>,
    element: ElementDecoder<T, R>,
) -> Result<Vec<T>, DecodeError> {
    let len = decode_slice_len(decoder)?;
    decoder.claim_container_read::<T>(len)?;
    let cap = MAX_PREALLOCATION_BYTES
        .checked_div(core::mem::size_of::<T>())
        .map_or(0, |max_elems| len.min(max_elems));
    let mut vec = Vec::with_capacity(cap);
    for _ in 0..len {
        decoder.unclaim_bytes_read(core::mem::size_of::<T>());
        vec.push(element(decoder)?);
    }
    Ok(vec)
}

/// First two fields consumed by #115 at ELF VA 0x2cdc130. The next field
/// starts at the call at 0x2cdc1ff. Field names and domain types are unknown.
#[derive(Debug, PartialEq, Eq)]
pub struct Prefix2cdc130 {
    pub first: [u8; 20],
    pub words: Vec<[u8; 32]>,
}

/// Decode only the prefix, preserving the reader for the remaining fields.
/// The caller charges the first field before checking the slice length.
pub fn decode_prefix_2cdc130(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<Prefix2cdc130, DecodeError> {
    decoder.claim_bytes_read(20)?;
    let mut first = [0; 20];
    decoder.reader.read(&mut first)?;
    let words = decode_vec_with(decoder, decode_u8_array::<32, _>)?;
    Ok(Prefix2cdc130 { first, words })
}

/// Wire values through the BlockParent discriminant. The variant body
/// remains unread at the call to 0x2e3c2e0 or 0x2e3c6c0.
#[derive(Debug, PartialEq, Eq)]
pub struct HeaderStart {
    pub prefix: Prefix2cdc130,
    pub seconds: i64,
    pub nanoseconds: u32,
    pub parent_tag: u32,
}

/// 0x2935ae0 remaps unsigned type diagnostics as well as decoding zigzag.
/// The nine-byte peek and consuming fallback disagree on expected width.
fn seconds_2935ae0(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<i64, DecodeError> {
    match u64::decode(decoder) {
        Ok(bits) => Ok(((bits >> 1) as i64) ^ -((bits & 1) as i64)),
        Err(DecodeError::InvalidIntegerType { expected, found }) => {
            let signed = |kind| match kind {
                IntegerType::U32 => IntegerType::I32,
                IntegerType::U64 => IntegerType::I64,
                IntegerType::U128 => IntegerType::I128,
                other => other,
            };
            Err(DecodeError::InvalidIntegerType {
                expected: signed(expected),
                found: signed(found),
            })
        }
        Err(error) => Err(error),
    }
}

/// Continue the lower header prefix through the two-way parent dispatch.
/// Retain the wire timestamp instead of exposing a packed calendar ABI.
pub fn decode_header_start(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<HeaderStart, DecodeError> {
    let prefix = decode_prefix_2cdc130(decoder)?;
    let seconds = seconds_2935ae0(decoder)?;
    let nanoseconds = u32::decode(decoder)?;
    // 0x1628f50 admits Gregorian years -262143 through 262142.
    // Extended fractions are legal only in the last second of a minute.
    if !(-8_334_601_228_800..8_210_266_876_800).contains(&seconds)
        || nanoseconds >= 2_000_000_000
        || (nanoseconds >= 1_000_000_000 && seconds.rem_euclid(60) != 59)
    {
        return Err(DecodeError::OtherString(format!(
            "invalid time secs={seconds} nsecs={nanoseconds}"
        )));
    }
    let parent_tag = u32::decode(decoder)?;
    if parent_tag > 1 {
        return Err(DecodeError::UnexpectedVariant {
            type_name: "BlockParent",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
            found: parent_tag,
        });
    }
    Ok(HeaderStart { prefix, seconds, nanoseconds, parent_tag })
}

/// Both parent paths converge on the same certificate reader at 0x2e3c2e0.
/// The timeout path first reads one additional word at 0x2e3c6e5.
#[derive(Debug, PartialEq, Eq)]
pub struct ParentPrefix {
    pub header: HeaderStart,
    pub timeout_word: Option<u64>,
    pub certificate_words: [u64; 5],
    pub certificate_bytes: [u8; 32],
}

/// Stop just before the vector call at 0x2e3c45e, retaining its length marker.
pub fn decode_parent_prefix(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<ParentPrefix, DecodeError> {
    let header = decode_header_start(decoder)?;
    let timeout_word = match header.parent_tag {
        1 => Some(u64::decode(decoder)?),
        _ => None,
    };
    let (certificate_words, certificate_bytes) = decode_qc_fields(decoder)?;
    Ok(ParentPrefix { header, timeout_word, certificate_words, certificate_bytes })
}

fn decode_qc_fields(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<([u64; 5], [u8; 32]), DecodeError> {
    let mut certificate_words = [0; 5];
    for word in &mut certificate_words {
        *word = u64::decode(decoder)?;
    }
    let certificate_bytes = decode_u8_array(decoder)?;
    Ok((certificate_words, certificate_bytes))
}

/// One wire row before sorting and duplicate removal. The vector reserves
/// the padded 96-byte size, then charges the individual fields (85 bytes).
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct CertificateRow {
    pub address: [u8; 20],
    pub tail: CertificateTail,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CertificateTail {
    pub first: [u64; 4],
    pub second: [u64; 4],
    pub trailing: u8,
}

const _: () = assert!(core::mem::size_of::<CertificateRow>() == 96);

#[inline(never)]
fn decode_limb_group(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<[u64; 4], DecodeError> {
    // 0x2cd7d90 reserves all four words even on a first-marker error.
    decoder.claim_bytes_read(32)?;
    let mut words = [0; 4];
    for word in &mut words {
        decoder.unclaim_bytes_read(8);
        *word = u64::decode(decoder)?;
    }
    Ok(words)
}

#[inline(never)]
pub fn decode_row_tail(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<CertificateTail, DecodeError> {
    Ok(CertificateTail {
        first: decode_limb_group(decoder)?,
        second: decode_limb_group(decoder)?,
        trailing: decode_trailing_byte(decoder)?,
    })
}

#[inline(always)]
fn decode_trailing_byte(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<u8, DecodeError> {
    decoder.claim_bytes_read(1)?;
    if let Some((&byte, rest)) = decoder.reader.slice.split_first() {
        decoder.reader.slice = rest;
        Ok(byte)
    } else {
        Err(DecodeError::UnexpectedEnd { additional: 1 })
    }
}

/// The row address has no length prefix. A short read leaves the input intact.
#[inline(never)]
pub fn decode_row_address(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<[u8; 20], DecodeError> {
    decoder.claim_bytes_read(20)?;
    let mut address = [0; 20];
    decoder.reader.read(&mut address)?;
    Ok(address)
}

fn decode_certificate_row(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<CertificateRow, DecodeError> {
    let address = decode_row_address(decoder)?;
    let tail = decode_row_tail(decoder)?;
    Ok(CertificateRow { address, tail })
}

/// Stop at the return from 0x232d270. Preserve duplicates and wire order
/// for the subsequent normalization stage in 0x2e3c2e0.
pub fn decode_parent_rows(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<(ParentPrefix, Vec<CertificateRow>), DecodeError> {
    let prefix = decode_parent_prefix(decoder)?;
    let rows = decode_vec_with(decoder, decode_certificate_row)?;
    Ok((prefix, rows))
}

/// Compact adjacent equal addresses in place, retaining the last complete row.
/// The caller at 0x2e3c4b0 has already ordered the input by address.
#[inline(never)]
pub fn compact_certificate_rows(rows: &mut Vec<CertificateRow>) {
    rows.dedup_by(|later, earlier| {
        if later.address == earlier.address {
            core::mem::swap(later, earlier);
            true
        } else {
            false
        }
    });
}

#[inline(never)]
pub fn normalize_certificate_rows(rows: &mut Vec<CertificateRow>) {
    rows.sort_by(|a, b| a.address.cmp(&b.address));
    compact_certificate_rows(rows);
}

/// Return the ordered, unique rows before the representation choice at 0x2e3c4c4.
pub fn decode_ordered_parent_rows(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<(ParentPrefix, Vec<CertificateRow>), DecodeError> {
    let (prefix, mut rows) = decode_parent_rows(decoder)?;
    normalize_certificate_rows(&mut rows);
    Ok((prefix, rows))
}

/// Storage selected by the number of distinct addresses, after compaction.
/// The variant is inferred from the two collection constructors at 0x2e3c4f4
/// and 0x2e3c5a8. This enum models their contents, not a stable wire tag.
#[derive(Debug, PartialEq, Eq)]
pub enum CertificateMap<T> {
    Small(std::collections::VecDeque<([u8; 20], T)>),
    Large(std::collections::BTreeMap<[u8; 20], T>),
}

impl<T> CertificateMap<T> {
    fn from_ordered(rows: Vec<([u8; 20], T)>) -> Self {
        if rows.len() <= 64 {
            let mut queue = std::collections::VecDeque::from(rows);
            queue.shrink_to_fit();
            Self::Small(queue)
        } else {
            Self::Large(rows.into_iter().collect())
        }
    }
}

/// Complete the shared certificate. Timeout-specific rows remain unread.
pub fn decode_parent_certificate(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<(ParentPrefix, CertificateMap<CertificateTail>), DecodeError> {
    let (prefix, rows) = decode_ordered_parent_rows(decoder)?;
    Ok((prefix, certificate_map(rows)))
}

fn certificate_map(rows: Vec<CertificateRow>) -> CertificateMap<CertificateTail> {
    let entries = rows.into_iter().map(|row| (row.address, row.tail)).collect();
    CertificateMap::from_ordered(entries)
}

#[derive(Debug, PartialEq, Eq)]
pub struct TimedTail {
    pub word: u64,
    pub tail: CertificateTail,
}

type TimedRow = ([u8; 20], TimedTail);
const _: () = assert!(core::mem::size_of::<TimedRow>() == 104);

/// 0x2935960 inserts a compact u64 between the address and the shared tail.
#[inline(never)]
fn decode_timed_row(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<TimedRow, DecodeError> {
    let address = decode_row_address(decoder)?;
    let word = u64::decode(decoder)?;
    let tail = decode_row_tail(decoder)?;
    Ok((address, TimedTail { word, tail }))
}

#[inline(never)]
fn compact_timed_rows(rows: &mut Vec<TimedRow>) {
    rows.dedup_by(|later, earlier| {
        if later.0 == earlier.0 {
            core::mem::swap(later, earlier);
            true
        } else {
            false
        }
    });
}

#[derive(Debug, PartialEq, Eq)]
pub struct DecodedParent {
    // Field order is drop order. When the optional QC fails, 0x2c98b20 frees the certificate rows,
    // then the timeout rows, and only then does 0x2cdc130 free the hash vector held by `prefix`.
    pub certificate: CertificateMap<CertificateTail>,
    /// Absent for direct parents. An empty timeout vector is still present.
    pub timed: Option<CertificateMap<TimedTail>>,
    pub prefix: ParentPrefix,
}

/// Consume through the parent body without touching the next header field.
pub fn decode_through_parent(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<DecodedParent, DecodeError> {
    let (prefix, certificate) = decode_parent_certificate(decoder)?;
    let timed = if prefix.timeout_word.is_some() {
        let mut rows = decode_vec_with(decoder, decode_timed_row)?;
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        compact_timed_rows(&mut rows);
        Some(CertificateMap::from_ordered(rows))
    } else {
        None
    };
    Ok(DecodedParent { prefix, certificate, timed })
}

/// Standalone certificate body at 0x2e3c2e0, without a parent discriminant.
#[derive(Debug, PartialEq, Eq)]
pub struct Qc {
    pub words: [u64; 5],
    pub bytes: [u8; 32],
    pub certificate: CertificateMap<CertificateTail>,
}

#[inline(never)]
pub fn decode_qc(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<Qc, DecodeError> {
    let (words, bytes) = decode_qc_fields(decoder)?;
    let mut rows = decode_vec_with(decoder, decode_certificate_row)?;
    normalize_certificate_rows(&mut rows);
    Ok(Qc { words, bytes, certificate: certificate_map(rows) })
}

/// 0x232b370 consumes exactly one tag byte, including for 251..=255.
#[inline(never)]
pub fn decode_optional_qc(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<Option<Qc>, DecodeError> {
    match decode_trailing_byte(decoder)? {
        0 => Ok(None),
        1 => decode_qc(decoder).map(Some),
        tag => Err(DecodeError::UnexpectedVariant {
            type_name: "core::option::Option<node::consensus::types::Qc>",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
            found: u32::from(tag),
        }),
    }
}

/// Wire fields through the return of 0x2cdc130. Only timeout parents
/// carry a final option tag, even when their timed map is empty.
#[derive(Debug, PartialEq, Eq)]
pub struct Header2cdc130 {
    pub parent: DecodedParent,
    pub timeout_qc: Option<Qc>,
}

#[inline(never)]
pub fn decode_header_2cdc130(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<Header2cdc130, DecodeError> {
    let parent = decode_through_parent(decoder)?;
    let timeout_qc = match parent.timed {
        None => None,
        Some(_) => decode_optional_qc(decoder)?,
    };
    Ok(Header2cdc130 { parent, timeout_qc })
}

/// Wire prefix at 0x2b6aea0. The tag selects one of seven payload decoders.
#[derive(Debug, PartialEq, Eq)]
pub struct MsgPrefix {
    pub address: [u8; 20],
    pub tag: u32,
}

#[inline(never)]
pub fn decode_msg_prefix(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<MsgPrefix, DecodeError> {
    let address = decode_row_address(decoder)?;
    let tag = u32::decode(decoder)?;
    if tag > 6 {
        return Err(DecodeError::UnexpectedVariant {
            type_name: "Msg",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 6 },
            found: tag,
        });
    }
    Ok(MsgPrefix { address, tag })
}

/// A partial dispatch result. Other arms still need their entire payload.
#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // Keep the decoded fields inline as in 0x2b6aea0.
pub enum MsgStep {
    Pending(MsgPrefix),
    TagFour {
        address: [u8; 20],
        tail: CertificateTail,
        body: MsgFourBody,
    },
    TagTwo {
        address: [u8; 20],
        tail: CertificateTail,
        header: Header2cdc130,
    },
}

/// Follow entries 2 and 4 of the table at 0x604ba4 through the common return.
#[inline(never)]
pub fn decode_msg_step(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<MsgStep, DecodeError> {
    let prefix = decode_msg_prefix(decoder)?;
    if !matches!(prefix.tag, 2 | 4) {
        return Ok(MsgStep::Pending(prefix));
    }
    let tail = decode_row_tail(decoder)?;
    if prefix.tag == 4 {
        let body = decode_msg_four_body(decoder)?;
        return Ok(MsgStep::TagFour { address: prefix.address, tail, body });
    }
    let header = decode_header_2cdc130(decoder)?;
    Ok(MsgStep::TagTwo { address: prefix.address, tail, header })
}

/// Payload following the outer tail in Msg arm 4 (0x2e41ae0).
#[derive(Debug, PartialEq, Eq)]
pub struct MsgFourBody {
    pub address: [u8; 20],
    pub words: [u64; 3],
    pub qc: Qc,
}

#[inline(never)]
pub fn decode_msg_four_body(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<MsgFourBody, DecodeError> {
    let address = decode_row_address(decoder)?;
    // Each call claims a word separately, unlike a four-limb group.
    let words = [u64::decode(decoder)?, u64::decode(decoder)?, u64::decode(decoder)?];
    let qc = decode_qc(decoder)?;
    Ok(MsgFourBody { address, words, qc })
}

/// Msg arm 3 after the shared tail (0x2e41660). No row count follows the bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct MsgThreeBody {
    pub bytes: [u8; 32],
    pub words: [u64; 5],
    pub address: [u8; 20],
}

#[inline(never)]
pub fn decode_msg_three_body(
    decoder: &mut DecoderImpl<SliceReader<'_>, Configuration>,
) -> Result<MsgThreeBody, DecodeError> {
    let address = decode_row_address(decoder)?;
    let pair = (u64::decode(decoder)?, u64::decode(decoder)?);
    let words = [pair.0, pair.1, u64::decode(decoder)?, u64::decode(decoder)?, u64::decode(decoder)?];
    let bytes = decode_u8_array(decoder)?;
    Ok(MsgThreeBody { bytes, words, address })
}
