#![forbid(unsafe_code)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

pub trait Config {
    fn limit(&self) -> Option<usize>;
}

#[derive(Clone, Copy, Default)]
pub struct Configuration {
    pub limit: Option<usize>,
}

impl Config for Configuration {
    #[inline]
    fn limit(&self) -> Option<usize> {
        self.limit
    }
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
        let (read_slice, remaining) = self.slice.split_at(bytes.len());
        bytes.copy_from_slice(read_slice);
        self.slice = remaining;
        Ok(())
    }
}

pub struct DecoderImpl<R, C> {
    pub reader: R,
    pub config: C,
    pub bytes_read: usize,
}

pub trait Decoder {
    type R: Reader;
    type C: Config;
    fn reader(&mut self) -> &mut Self::R;
    fn config(&self) -> &Self::C;
    fn claim_bytes_read(&mut self, n: usize) -> Result<(), DecodeError>;
    fn unclaim_bytes_read(&mut self, n: usize);
    #[inline]
    fn claim_container_read<T>(&mut self, len: usize) -> Result<(), DecodeError> {
        if self.config().limit().is_some() {
            match len.checked_mul(core::mem::size_of::<T>()) {
                Some(bytes) => self.claim_bytes_read(bytes),
                None => Err(DecodeError::LimitExceeded),
            }
        } else {
            Ok(())
        }
    }
}

impl<R: Reader, C: Config> Decoder for DecoderImpl<R, C> {
    type R = R;
    type C = C;
    #[inline]
    fn reader(&mut self) -> &mut Self::R { &mut self.reader }
    #[inline]
    fn config(&self) -> &Self::C { &self.config }
    #[inline]
    fn claim_bytes_read(&mut self, n: usize) -> Result<(), DecodeError> {
        if let Some(limit) = self.config.limit() {
            self.bytes_read = self.bytes_read.checked_add(n).ok_or_else(|| DecodeError::LimitExceeded)?;
            if self.bytes_read > limit {
                Err(DecodeError::LimitExceeded)
            } else {
                Ok(())
            }
        } else {
            Ok(())
        }
    }
    #[inline]
    fn unclaim_bytes_read(&mut self, n: usize) {
        if self.config.limit().is_some() {
            self.bytes_read -= n;
        }
    }
}

pub trait Decode: Sized {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError>;
}

impl Decode for u8 {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(1)?;
        let mut b = [0u8; 1];
        decoder.reader().read(&mut b)?;
        Ok(b[0])
    }
}

impl Decode for u64 {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let mut b = [0u8; 8];
        decoder.reader().read(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}

#[inline]
pub fn decode_slice_len<D: Decoder>(decoder: &mut D) -> Result<usize, DecodeError> {
    let v = u64::decode(decoder)?;
    v.try_into().map_err(|_| DecodeError::OutsideUsizeRange(v))
}

pub const MAX_PREALLOCATION_SIZE: usize = 1024 * 1024;

#[inline(never)]
pub fn decode_vec_with<T, D: Decoder>(
    decoder: &mut D,
    decode_elem: fn(&mut D) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let len = decode_slice_len(decoder)?;
    decoder.claim_container_read::<T>(len)?;
    let elem_size = core::mem::size_of::<T>();
    let cap = if elem_size == 0 {
        0
    } else {
        len.min(MAX_PREALLOCATION_SIZE / elem_size)
    };
    let mut vec = Vec::with_capacity(cap);
    for _ in 0..len {
        decoder.unclaim_bytes_read(elem_size);
        vec.push(decode_elem(decoder)?);
    }
    Ok(vec)
}

impl<T: Decode> Decode for Vec<T> {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let len = decode_slice_len(decoder)?;
        decoder.claim_container_read::<T>(len)?;
        let elem_size = core::mem::size_of::<T>();
        let cap = if elem_size == 0 {
            0
        } else {
            len.min(MAX_PREALLOCATION_SIZE / elem_size)
        };
        let mut vec = Vec::with_capacity(cap);
        for _ in 0..len {
            decoder.unclaim_bytes_read(elem_size);
            let elem = T::decode(decoder)?;
            vec.push(elem);
        }
        Ok(vec)
    }
}

impl Decode for Box<[u8]> {
    #[inline(always)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        Ok(decode_vec_with(decoder, u8::decode::<D>)?.into_boxed_slice())
    }
}

impl<A: Decode, B: Decode> Decode for (A, B) {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        Ok((A::decode(decoder)?, B::decode(decoder)?))
    }
}

// Keep Arc<Box<dyn Send + Sync>>::drop_slow external (unwinding GOT call)
#[inline(never)]
pub fn keep_arc_drop_slow_external(a: Arc<Box<dyn Send + Sync>>) {
    drop(core::hint::black_box(a));
}

// --- Encoder side for 0x58239f0 (encode_to_vec_sized) ---
pub trait Writer {
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError>;
    #[inline]
    fn write_u8(&mut self, byte: u8) -> Result<(), EncodeError> {
        self.write(&[byte])
    }
}

#[derive(Default)]
pub struct SizeWriter {
    pub bytes_written: usize,
}

impl Writer for SizeWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.bytes_written += bytes.len();
        Ok(())
    }
    #[inline]
    fn write_u8(&mut self, _byte: u8) -> Result<(), EncodeError> {
        self.bytes_written += 1;
        Ok(())
    }
}

pub struct VecWriter {
    pub vec: Vec<u8>,
}

impl VecWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self { vec: Vec::with_capacity(cap) }
    }
    pub fn collect(self) -> Vec<u8> {
        self.vec
    }
}

impl Writer for VecWriter {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.vec.extend_from_slice(bytes);
        Ok(())
    }
}

pub trait Encoder {
    type W: Writer;
    fn writer(&mut self) -> &mut Self::W;
    fn config(&self) -> &Configuration;
}

pub struct EncoderImpl<W: Writer, C> {
    pub writer: W,
    pub config: C,
}

impl<W: Writer> EncoderImpl<W, Configuration> {
    pub const fn new(writer: W, config: Configuration) -> Self {
        Self { writer, config }
    }
    pub fn into_writer(self) -> W {
        self.writer
    }
}

impl<W: Writer> Encoder for EncoderImpl<W, Configuration> {
    type W = W;
    #[inline]
    fn writer(&mut self) -> &mut W { &mut self.writer }
    #[inline]
    fn config(&self) -> &Configuration { &self.config }
}

pub trait Encode {
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError>;
}

static OPAQUE_VARINT: AtomicUsize = AtomicUsize::new(0);

#[inline(never)]
pub fn varint_encode_u64<W: Writer>(writer: &mut W, val: u64) -> Result<(), EncodeError> {
    if OPAQUE_VARINT.fetch_add(val as usize, Ordering::Relaxed) == usize::MAX {
        return Err(EncodeError::UnexpectedEnd);
    }
    if val < 251 {
        writer.write(&[val as u8])
    } else if val <= u16::MAX as u64 {
        writer.write(&[251])?;
        writer.write(&(val as u16).to_le_bytes())
    } else if val <= u32::MAX as u64 {
        writer.write(&[252])?;
        writer.write(&(val as u32).to_le_bytes())
    } else {
        writer.write(&[253])?;
        writer.write(&val.to_le_bytes())
    }
}

impl Encode for u64 {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        varint_encode_u64(encoder.writer(), *self)
    }
}

impl<const N: usize> Encode for [u8; N] {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encoder.writer().write(self)
    }
}

#[inline(never)]
pub fn encode_to_vec_sized<E: Encode>(val: &E, config: Configuration) -> Result<Vec<u8>, EncodeError> {
    let size = {
        let mut size_enc = EncoderImpl::new(SizeWriter::default(), config);
        val.encode(&mut size_enc)?;
        size_enc.into_writer().bytes_written
    };
    let writer = VecWriter::with_capacity(size);
    let mut encoder = EncoderImpl::new(writer, config);
    val.encode(&mut encoder)?;
    Ok(encoder.into_writer().collect())
}

#[repr(C)]
pub struct Elem40WithArc {
    pub data: [u64; 4],
    pub arc: Arc<Box<dyn Send + Sync>>,
}

static C_E40: AtomicUsize = AtomicUsize::new(0);
impl Decode for Elem40WithArc {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let _ = core::hint::black_box(decoder);
        let c = C_E40.fetch_add(1, Ordering::Relaxed);
        if c == 1 { panic!("e"); }
        if c == usize::MAX { return Err(DecodeError::LimitExceeded); }
        Ok(Elem40WithArc {
            data: [c as u64; 4],
            arc: Arc::new(Box::new(c as u64)),
        })
    }
}

#[inline(never)]
pub fn keep_vec_arc_grow_one(v: &mut Vec<Arc<Box<dyn Send + Sync>>>, x: Arc<Box<dyn Send + Sync>>) {
    v.push(core::hint::black_box(x));
}

#[inline(never)]
pub fn keep_vec_e40_grow_one(v: &mut Vec<Elem40WithArc>, x: Elem40WithArc) {
    v.push(core::hint::black_box(x));
}

#[inline(never)]
pub fn keep_rawvec_reserve(v: &mut Vec<u32>, n: usize) {
    v.reserve(core::hint::black_box(n));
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
impl Encode for u8 {
    #[inline]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        encoder.writer().write_u8(*self)
    }
}
impl Encode for u32 {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        let val = *self;
        if encoder.config().limit == Some(val as usize) {
            return Err(EncodeError::UnexpectedEnd);
        }
        Ok(())
    }
}

impl<T: Encode> Encode for &T {
    #[inline(never)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}
impl<T: Encode> Encode for Arc<T> {
    #[inline(always)]
    fn encode<E: Encoder>(&self, encoder: &mut E) -> Result<(), EncodeError> {
        (**self).encode(encoder)
    }
}
impl<T: Encode> Encode for Option<T> {
    #[inline(always)]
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
