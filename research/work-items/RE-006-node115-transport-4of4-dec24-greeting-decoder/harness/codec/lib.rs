//! Little-endian slice specialization adapted from RE-005-node115-bincode-fork-cross-cgu-identity.
use bincode_fork::{DecodeError, Endian, IntegerType};
#[derive(Clone, Copy)]
pub struct Configuration {
    pub limit: Option<usize>,
}

impl Configuration {
    #[inline(always)]
    pub fn limit(&self) -> Option<usize> {
        self.limit
    }
}
pub const SINGLE_BYTE_MAX: u8 = 250;
pub const U16_BYTE: u8 = 251;
pub const U32_BYTE: u8 = 252;
pub const U64_BYTE: u8 = 253;
pub const U128_BYTE: u8 = 254;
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

impl<R: Reader> DecoderImpl<R, Configuration> {
    #[inline(always)]
    pub fn claim_bytes_read(&mut self, n: usize) -> Result<(), DecodeError> {
        if let Some(limit) = self.config.limit() {
            self.bytes_read = self
                .bytes_read
                .checked_add(n)
                .ok_or_else(|| DecodeError::LimitExceeded)?;
            if self.bytes_read > limit {
                return Err(DecodeError::LimitExceeded);
            }
        }
        Ok(())
    }
}

#[cold]
#[inline(never)]
pub fn invalid_varint_discriminant(expected: IntegerType, found: IntegerType) -> DecodeError {
    DecodeError::InvalidIntegerType { expected, found }
}

#[cold]
#[inline(never)]
pub fn varint_decode_u32_slow<R: Reader>(
    reader: &mut R,
    endian: Endian,
) -> Result<u32, DecodeError> {
    let mut bytes = [0u8; 4];
    reader.read(&mut bytes[..1])?;
    match bytes[0] {
        byte @ 0..=SINGLE_BYTE_MAX => Ok(byte as u32),
        U16_BYTE => {
            reader.read(&mut bytes[..2])?;
            Ok(match endian {
                Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
                Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
            } as u32)
        }
        U32_BYTE => {
            reader.read(&mut bytes)?;
            Ok(match endian {
                Endian::Little => u32::from_le_bytes(bytes),
                Endian::Big => u32::from_be_bytes(bytes),
            })
        }
        U64_BYTE => Err(invalid_varint_discriminant(
            IntegerType::U32,
            IntegerType::U64,
        )),
        U128_BYTE => Err(invalid_varint_discriminant(
            IntegerType::U32,
            IntegerType::U128,
        )),
        _ => Err(invalid_varint_discriminant(
            IntegerType::U32,
            IntegerType::Reserved,
        )),
    }
}

pub trait Decode: Sized {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError>;
}

impl Decode for u8 {
    #[inline]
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
                U32_BYTE => (
                    u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]),
                    5,
                ),
                U64_BYTE => {
                    return Err(invalid_varint_discriminant(
                        IntegerType::U32,
                        IntegerType::U64,
                    ))
                }
                U128_BYTE => {
                    return Err(invalid_varint_discriminant(
                        IntegerType::U32,
                        IntegerType::U128,
                    ))
                }
                _ => {
                    return Err(invalid_varint_discriminant(
                        IntegerType::U32,
                        IntegerType::Reserved,
                    ))
                }
            };
            decoder.reader.consume(len);
            Ok(val)
        } else {
            varint_decode_u32_slow(&mut decoder.reader, Endian::Little)
        }
    }
}

impl Decode for bool {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        match u8::decode(decoder)? {
            0 => Ok(false),
            1 => Ok(true),
            byte => Err(DecodeError::InvalidBooleanValue(byte)),
        }
    }
}
