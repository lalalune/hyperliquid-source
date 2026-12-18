#![forbid(unsafe_code)]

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
