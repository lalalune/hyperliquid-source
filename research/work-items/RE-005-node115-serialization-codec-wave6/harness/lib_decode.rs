#![forbid(unsafe_code)]
//! Copied from research/work-items/RE-005-i3929-serialization-vec-decode/bincode_fork.rs; this packet appends
//! impl Decode for u32 (an out-of-line call target) and decode_from_slice at the end. MIT.
//! RE-005 peer-entry packet appends: usize Decode (out-of-line call target), u8 and bool (bincode 2.0.1 shape:
//! claim 1, peek_read/consume, read fallback; InvalidBooleanValue), std Ipv4Addr (four raw bytes, no claim),
//! and the 2-tuple impl.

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
    #[inline]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decode_vec_fn(decoder, T::decode)
    }
}
#[cfg(any())]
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

impl Decode for usize {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        Ok(u64::decode(decoder)? as usize)
    }
}

impl Decode for u8 {
    #[inline]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(1)?;
        if let Some(buf) = decoder.reader().peek_read(1) {
            let byte = buf[0];
            decoder.reader().consume(1);
            Ok(byte)
        } else {
            let mut bytes = [0u8; 1];
            decoder.reader().read(&mut bytes)?;
            Ok(bytes[0])
        }
    }
}

impl Decode for bool {
    #[inline]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        match u8::decode(decoder)? {
            0 => Ok(false),
            1 => Ok(true),
            x => Err(DecodeError::InvalidBooleanValue(x)),
        }
    }
}

impl Decode for std::net::Ipv4Addr {
    #[inline]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let mut buff = [0u8; 4];
        decoder.reader().read(&mut buff)?;
        Ok(Self::from(buff))
    }
}

impl<A: Decode, B: Decode> Decode for (A, B) {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        Ok((A::decode(decoder)?, B::decode(decoder)?))
    }
}


#[inline(never)]
pub fn decode_vec_fn<T, D: Decoder>(
    decoder: &mut D,
    f: fn(&mut D) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let len = <usize as Decode>::decode(decoder)?;
    let mut v = Vec::with_capacity(len);
    for _ in 0..len {
        v.push(f(decoder)?);
    }
    Ok(v)
}

#[inline]
pub fn decode_option_variant<D: Decoder>(
    decoder: &mut D,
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
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        match decode_option_variant(decoder, core::any::type_name::<Option<T>>())? {
            Some(_) => {
                let val = T::decode(decoder)?;
                Ok(Some(val))
            }
            None => Ok(None),
        }
    }
}

impl<T: Decode, U: Decode> Decode for Result<T, U> {
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let is_ok = u32::decode(decoder)?;
        match is_ok {
            0 => {
                let t = T::decode(decoder)?;
                Ok(Ok(t))
            }
            1 => {
                let u = U::decode(decoder)?;
                Ok(Err(u))
            }
            x => Err(DecodeError::UnexpectedVariant {
                found: x,
                allowed: &AllowedEnumVariants::Range { max: 1, min: 0 },
                type_name: core::any::type_name::<Result<T, U>>(),
            }),
        }
    }
}

impl Decode for [u8; 32] {
    #[inline]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let mut out = [0u8; 32];
        decoder.reader().read(&mut out)?;
        Ok(out)
    }
}

impl Decode for [u8; 20] {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let mut out = [0u8; 20];
        decoder.reader().read(&mut out)?;
        Ok(out)
    }
}
