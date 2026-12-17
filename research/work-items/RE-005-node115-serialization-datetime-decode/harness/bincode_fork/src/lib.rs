#![forbid(unsafe_code)]
//! Copied from research/work-items/RE-005-i3929-serialization-vec-decode/bincode_fork.rs; this packet appends
//! impl Decode for u32 (an out-of-line call target) and decode_from_slice at the end. MIT.
//! RE-005 abci-greeting packet changes: Reader::remaining_len, decode_byte_vec (claim_container_read::<u8>,
//! InvalidBytesLength before allocating, vec![0u8; len], read), and SliceReader::read without inline(always).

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

pub trait Config {
    fn limit(&self) -> Option<usize>;
}

#[derive(Clone, Copy)]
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
    #[inline]
    fn peek_read(&mut self, _n: usize) -> Option<&[u8]> {
        None
    }
    #[inline]
    fn consume(&mut self, _n: usize) {}
    #[inline]
    fn remaining_len(&self) -> Option<usize> {
        None
    }
}

pub struct SliceReader<'storage> {
    pub slice: &'storage [u8],
}

impl<'storage> Reader for SliceReader<'storage> {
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
    #[inline]
    fn remaining_len(&self) -> Option<usize> {
        Some(self.slice.len())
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
    fn reader(&mut self) -> &mut Self::R {
        &mut self.reader
    }
    #[inline]
    fn config(&self) -> &Self::C {
        &self.config
    }
    #[inline]
    fn claim_bytes_read(&mut self, n: usize) -> Result<(), DecodeError> {
        if let Some(limit) = self.config.limit() {
            self.bytes_read = self
                .bytes_read
                .checked_add(n)
                .ok_or_else(|| DecodeError::LimitExceeded)?;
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
            vec.push(T::decode(decoder)?);
        }
        Ok(vec)
    }
}

impl Decode for u32 {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let mut b = [0u8; 4];
        decoder.reader().read(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
}

pub fn decode_from_slice<D: Decode, C: Config>(src: &[u8], config: C) -> Result<(D, usize), DecodeError> {
    let reader = SliceReader { slice: src };
    let mut decoder = DecoderImpl { reader, config, bytes_read: 0 };
    let result = D::decode(&mut decoder)?;
    let bytes_read = src.len() - decoder.reader.slice.len();
    Ok((result, bytes_read))
}

/// Fork byte-vector decode: length, limit claim, InvalidBytesLength before allocating, then copy.
#[inline]
pub fn decode_byte_vec<D: Decoder>(decoder: &mut D) -> Result<Vec<u8>, DecodeError> {
    let len = decode_slice_len(decoder)?;
    decoder.claim_container_read::<u8>(len)?;
    if let Some(remaining) = decoder.reader().remaining_len() {
        if remaining < len {
            return Err(DecodeError::InvalidBytesLength);
        }
    }
    let mut buf = vec![0u8; len];
    decoder.reader().read(&mut buf)?;
    Ok(buf)
}

/// Byte order passed at run time to the out-of-line varint readers (bincode 2.0.1 Endianness).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Endianness {
    Little,
    Big,
}

/// Out-of-line stand-in for the registered varint_decode_i64::<SliceReader> (node 0x5659e00).
#[inline(never)]
pub fn varint_decode_i64<R: Reader>(read: &mut R, endian: Endianness) -> Result<i64, DecodeError> {
    let mut b = [0u8; 8];
    read.read(&mut b)?;
    Ok(match std::hint::black_box(endian) {
        Endianness::Little => i64::from_le_bytes(b),
        Endianness::Big => i64::from_be_bytes(b),
    })
}

impl Decode for i64 {
    #[inline]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(8)?;
        varint_decode_i64(decoder.reader(), Endianness::Little)
    }
}

impl Decode for chrono::DateTime<chrono::Utc> {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let (secs, nsecs) = <(i64, u32)>::decode(decoder)?;
        match chrono::DateTime::from_timestamp(secs, nsecs) {
            Some(t) => Ok(t),
            None => Err(DecodeError::OtherString(format!("invalid time secs={secs} nsecs={nsecs}"))),
        }
    }
}

impl<A: Decode, B: Decode> Decode for (A, B) {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        Ok((A::decode(decoder)?, B::decode(decoder)?))
    }
}
