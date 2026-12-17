#![forbid(unsafe_code)]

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
    InvalidDuration { secs: u64, nanos: u32 },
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

/// Integer decoders in their own module, so rustc gives them their own codegen unit.
pub mod int {
    use super::*;

    impl Decode for u64 {
        #[inline(never)]
        fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
            let mut b = [0u8; 8];
            decoder.reader().read(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
    }

    /// Only makes the unit large enough that rustc does not merge it into another one.
    #[inline(never)]
    pub fn words<const N: usize, D: Decoder>(decoder: &mut D) -> Result<[u64; N], DecodeError> {
        let mut out = [0u64; N];
        for x in &mut out {
            *x = u64::decode(decoder)?;
        }
        Ok(out)
    }
}

/// Decodes two vectors. The only caller of `<Vec<T> as Decode>::decode` for its `T`, so that decoder stays private.
#[inline(never)]
pub fn decode_pair<T: Decode, D: Decoder>(decoder: &mut D) -> Result<(Vec<T>, Vec<T>), DecodeError> {
    Ok((Decode::decode(decoder)?, Decode::decode(decoder)?))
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

impl Decode for [u8; 20] {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(20)?;
        let mut buf = [0u8; 20];
        decoder.reader().read(&mut buf)?;
        Ok(buf)
    }
}

impl<T: Decode + Ord> Decode for std::collections::BTreeSet<T> {
    #[inline(never)]
    fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
        let len = decode_slice_len(decoder)?;
        decoder.claim_container_read::<T>(len)?;
        let mut map = std::collections::BTreeSet::new();
        for _ in 0..len {
            decoder.unclaim_bytes_read(core::mem::size_of::<T>());
            let key = T::decode(decoder)?;
            map.insert(key);
        }
        Ok(map)
    }
}
