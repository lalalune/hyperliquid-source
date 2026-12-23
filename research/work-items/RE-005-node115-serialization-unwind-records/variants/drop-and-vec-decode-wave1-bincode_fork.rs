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
    InvalidDuration { secs: i64, nanos: u32 },
    InvalidSystemTime { duration: core::time::Duration },
    CStringNulError { position: usize },
    Io { inner: std::io::Error, additional: usize },
    Other(&'static str),
    OtherString(String),
}

#[allow(dead_code)]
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

pub mod varint {
    use super::*;

    pub const SINGLE_BYTE_MAX: u8 = 250;
    pub const U16_BYTE: u8 = 251;
    pub const U32_BYTE: u8 = 252;
    pub const U64_BYTE: u8 = 253;
    pub const U128_BYTE: u8 = 254;

    #[cold]
    #[inline(never)]
    pub fn invalid_varint_discriminant<T>(expected: IntegerType, found: IntegerType) -> Result<T, DecodeError> {
        Err(DecodeError::InvalidIntegerType { expected, found })
    }

    #[cold]
    #[inline(never)]
    pub fn varint_decode_u64_slow(reader: &mut dyn Reader) -> Result<u64, DecodeError> {
        let mut bytes = [0u8; 8];
        reader.read(&mut bytes[..1])?;
        match bytes[0] {
            byte @ 0..=SINGLE_BYTE_MAX => Ok(byte as u64),
            U16_BYTE => {
                reader.read(&mut bytes[..2])?;
                Ok(u16::from_le_bytes([bytes[0], bytes[1]]) as u64)
            }
            U32_BYTE => {
                reader.read(&mut bytes[..4])?;
                Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64)
            }
            U64_BYTE => {
                reader.read(&mut bytes)?;
                Ok(u64::from_le_bytes(bytes))
            }
            U128_BYTE => invalid_varint_discriminant(IntegerType::U64, IntegerType::U128),
            _ => invalid_varint_discriminant(IntegerType::U64, IntegerType::Reserved),
        }
    }

    impl Decode for u64 {
        #[inline(never)]
        fn decode<D: Decoder>(decoder: &mut D) -> Result<Self, DecodeError> {
            decoder.claim_bytes_read(8)?;
            if let Some(bytes) = decoder.reader().peek_read(9) {
                let (val, len) = match bytes[0] {
                    byte @ 0..=SINGLE_BYTE_MAX => (byte as u64, 1),
                    U16_BYTE => (u16::from_le_bytes([bytes[1], bytes[2]]) as u64, 3),
                    U32_BYTE => (u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as u64, 5),
                    U64_BYTE => (u64::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8]]), 9),
                    U128_BYTE => return invalid_varint_discriminant(IntegerType::U32, IntegerType::U128),
                    _ => return invalid_varint_discriminant(IntegerType::U32, IntegerType::Reserved),
                };
                decoder.reader().consume(len);
                Ok(val)
            } else {
                varint_decode_u64_slow(decoder.reader())
            }
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_error_layout_matches_node115() {
        assert_eq!(core::mem::size_of::<EncodeError>(), 0x20);
        assert_eq!(core::mem::size_of::<Result<(), EncodeError>>(), 0x20);
    }

    #[test]
    fn decode_vec_with_roundtrip_and_limit_checks() {
        // varint: length 2, then two u16-tagged elements
        let buf: Vec<u8> = vec![2, varint::U16_BYTE, 0x22, 0x11, varint::U16_BYTE, 0x44, 0x33];
        let mut dec = DecoderImpl {
            reader: SliceReader { slice: &buf },
            config: Configuration { limit: Some(64) },
            bytes_read: 0,
        };
        let out = decode_vec_with(&mut dec, |d| u64::decode(d)).unwrap();
        assert_eq!(out, vec![0x1122, 0x3344]);

        let mut limit_dec = DecoderImpl {
            reader: SliceReader { slice: &buf },
            config: Configuration { limit: Some(8) },
            bytes_read: 0,
        };
        assert!(matches!(
            decode_vec_with(&mut limit_dec, |d| u64::decode(d)),
            Err(DecodeError::LimitExceeded)
        ));

        let mut trunc_dec = DecoderImpl {
            reader: SliceReader { slice: &buf[..5] },
            config: Configuration { limit: None },
            bytes_read: 0,
        };
        assert!(matches!(
            decode_vec_with(&mut trunc_dec, |d| u64::decode(d)),
            Err(DecodeError::UnexpectedEnd { .. })
        ));
    }
}
