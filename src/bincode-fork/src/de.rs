//! Decoder traits, readers, limit accounting, and primitive/container implementations
//! matching Hyperliquid node #115 `z_forks/bincode-fork` (`src/de/decoder.rs`,
//! `src/de/impls.rs`, and varint readers `0x5821150`/`0x5821250`/`0x5821340`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io::Read;
use std::num::{
    NonZeroI8, NonZeroI16, NonZeroI32, NonZeroI64, NonZeroI128, NonZeroIsize, NonZeroU8,
    NonZeroU16, NonZeroU32, NonZeroU64, NonZeroU128, NonZeroUsize,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::{Configuration, Endian, IntEncoding, Limit};
use crate::enc::ByteVec;
use crate::error::{AllowedEnumVariants, DecodeError, IntegerType};

pub mod heartbeat;

/// Maximum preallocation budget per container decode observed in node #115 `0x58245fe`
/// (`cmpq $0xa3d, %r12` for 400-byte elements => `1_048_576 / 400 = 2621`).
pub const MAX_PREALLOCATION_SIZE: usize = 1024 * 1024;

static OPTION_VARIANTS: AllowedEnumVariants = AllowedEnumVariants::Range { min: 0, max: 1 };
static RESULT_VARIANTS: AllowedEnumVariants = AllowedEnumVariants::Range { min: 0, max: 1 };

/// Byte source abstraction matching `bincode::de::read::Reader`.
pub trait Reader {
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError>;

    /// Remaining slice length when backed by an in-memory slice.
    /// Used by `z_forks/bincode-fork`'s `InvalidBytesLength` pre-allocation check.
    fn remaining_len(&self) -> Option<usize> {
        None
    }

    fn peek_slice(&self) -> Option<&[u8]> {
        None
    }

    fn advance(&mut self, _n: usize) -> bool {
        false
    }
}

/// Borrowed slice reader matching node #115 decoder state (`+0x10` ptr, `+0x18` len).
#[derive(Clone, Copy, Debug)]
pub struct SliceReader<'a> {
    slice: &'a [u8],
}

impl<'a> SliceReader<'a> {
    pub const fn new(slice: &'a [u8]) -> Self {
        Self { slice }
    }

    pub const fn remaining(&self) -> &'a [u8] {
        self.slice
    }
}

impl Reader for SliceReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError> {
        if bytes.len() > self.slice.len() {
            return Err(DecodeError::UnexpectedEnd {
                additional: bytes.len() - self.slice.len(),
            });
        }
        let (head, tail) = self.slice.split_at(bytes.len());
        bytes.copy_from_slice(head);
        self.slice = tail;
        Ok(())
    }

    fn remaining_len(&self) -> Option<usize> {
        Some(self.slice.len())
    }

    fn peek_slice(&self) -> Option<&[u8]> {
        Some(self.slice)
    }

    fn advance(&mut self, n: usize) -> bool {
        if n <= self.slice.len() {
            self.slice = &self.slice[n..];
            true
        } else {
            false
        }
    }
}

/// Decoder state for the #115 serialization fork. For the standard slice
/// decoder passed to TCP greeting decode at 0x27000fc, the limit and slice
/// precede the cumulative charge.
///
/// The greeting at 0x2ce1590 and both calls to 0x2cd79c0 use these fields.
/// - `config` (`+0x0` mode, `+0x8` limit)
/// - `reader` (`+0x10` ptr, `+0x18` len)
/// - `bytes_read` (`+0x20` cumulative claimed bytes)
#[repr(C)]
pub struct DecoderImpl<R> {
    config: DecoderConfig,
    reader: R,
    bytes_read: u64,
}

#[repr(u32)]
enum LimitMode {
    Unlimited,
    Limited,
}

// #115 compares a dword at +0 with 1 and loads the limit at +8.
// The public Configuration would shift the reader by eight bytes.
// Keep this crate's runtime format options in the intervening space.
// Their location is a local choice. The TCP path uses Little and Varint.
#[repr(C)]
struct DecoderConfig {
    mode: LimitMode,
    endian: Endian,
    int_encoding: IntEncoding,
    maximum: u64,
}

impl From<Configuration> for DecoderConfig {
    fn from(config: Configuration) -> Self {
        let (mode, maximum) = match config.limit {
            Limit::NoLimit => (LimitMode::Unlimited, 0),
            Limit::Bytes(n) => (LimitMode::Limited, n),
        };
        Self {
            mode,
            endian: config.endian,
            int_encoding: config.int_encoding,
            maximum,
        }
    }
}

impl DecoderConfig {
    fn limit(&self) -> Limit {
        match self.mode {
            LimitMode::Unlimited => Limit::NoLimit,
            LimitMode::Limited => Limit::Bytes(self.maximum),
        }
    }
}

impl<R: Reader> DecoderImpl<R> {
    pub fn new(reader: R, config: Configuration) -> Self {
        Self::with_initial_bytes_read(reader, config, 0)
    }

    pub fn with_initial_bytes_read(reader: R, config: Configuration, bytes_read: u64) -> Self {
        Self {
            reader,
            config: config.into(),
            bytes_read,
        }
    }

    pub fn config(&self) -> Configuration {
        Configuration {
            limit: self.config.limit(),
            endian: self.config.endian,
            int_encoding: self.config.int_encoding,
        }
    }

    pub fn reader(&self) -> &R {
        &self.reader
    }

    pub fn reader_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Claim `n` bytes against the configured limit.
    ///
    /// Matches node #115 `0x5821150`/`0x5821250`/`0x5821340` exact side effects:
    /// - Arithmetic overflow returns `LimitExceeded` WITHOUT mutating `bytes_read`.
    /// - Otherwise, the sum is STORED into `bytes_read` BEFORE comparing `> limit`,
    ///   so an over-limit charge remains recorded after returning `LimitExceeded`.
    pub fn claim_bytes_read(&mut self, n: usize) -> Result<(), DecodeError> {
        if let Limit::Bytes(limit) = self.config.limit() {
            let next = self
                .bytes_read
                .checked_add(n as u64)
                .ok_or(DecodeError::LimitExceeded)?;
            self.bytes_read = next;
            if next > limit {
                return Err(DecodeError::LimitExceeded);
            }
        }
        Ok(())
    }

    /// Claim container payload bytes `len * size_of::<T>()`, matching `0x58245aa..0x58245ca`.
    pub fn claim_container_read<T>(&mut self, len: usize) -> Result<(), DecodeError> {
        self.claim_items(len, core::mem::size_of::<T>())
    }

    fn claim_items(&mut self, len: usize, charge: usize) -> Result<(), DecodeError> {
        if let Limit::Bytes(limit) = self.config.limit() {
            let per_item = charge.max(1) as u64;
            let total = (len as u64)
                .checked_mul(per_item)
                .ok_or(DecodeError::LimitExceeded)?;
            let next = self
                .bytes_read
                .checked_add(total)
                .ok_or(DecodeError::LimitExceeded)?;
            self.bytes_read = next;
            if next > limit {
                return Err(DecodeError::LimitExceeded);
            }
        }
        Ok(())
    }

    /// Refund previously pre-claimed bytes before decoding an element, matching
    /// `z_forks/bincode-fork/src/de/decoder.rs:93:13` (`0x5824692..0x58246aa`, `0x5821606..0x5821618`).
    pub fn unclaim_bytes_read(&mut self, n: usize) {
        if let Limit::Bytes(_) = self.config.limit() {
            self.bytes_read = self
                .bytes_read
                .checked_sub(n as u64)
                .expect("bincode-fork::de::decoder: unclaim_bytes_read underflow");
        }
    }

    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        self.claim_bytes_read(1)?;
        let mut buf = [0u8; 1];
        self.reader.read(&mut buf)?;
        Ok(buf[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, DecodeError> {
        self.claim_bytes_read(2)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 2];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => u16::from_le_bytes(buf),
                    Endian::Big => u16::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => self.read_varint_u16(),
        }
    }

    pub fn read_u32(&mut self) -> Result<u32, DecodeError> {
        self.claim_bytes_read(4)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 4];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => u32::from_le_bytes(buf),
                    Endian::Big => u32::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => self.read_varint_u32(),
        }
    }

    pub fn read_u64(&mut self) -> Result<u64, DecodeError> {
        self.claim_bytes_read(8)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 8];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => u64::from_le_bytes(buf),
                    Endian::Big => u64::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => self.read_varint_u64(IntegerType::U32, IntegerType::U64),
        }
    }

    pub fn read_usize(&mut self) -> Result<usize, DecodeError> {
        self.claim_bytes_read(core::mem::size_of::<usize>())?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 8];
                self.reader.read(&mut buf)?;
                let v = match self.config.endian {
                    Endian::Little => u64::from_le_bytes(buf),
                    Endian::Big => u64::from_be_bytes(buf),
                };
                usize::try_from(v).map_err(|_| DecodeError::OutsideUsizeRange(v))
            }
            IntEncoding::Varint => {
                // Node #115 `0x5821340` / `0x5822710` reports `expected = IntegerType::Usize` (5)
                // on both fast and slow paths.
                let v = self.read_varint_u64(IntegerType::Usize, IntegerType::Usize)?;
                usize::try_from(v).map_err(|_| DecodeError::OutsideUsizeRange(v))
            }
        }
    }

    pub fn read_u128(&mut self) -> Result<u128, DecodeError> {
        self.claim_bytes_read(16)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 16];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => u128::from_le_bytes(buf),
                    Endian::Big => u128::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => self.read_varint_u128(),
        }
    }

    pub fn read_i8(&mut self) -> Result<i8, DecodeError> {
        Ok(self.read_u8()? as i8)
    }

    pub fn read_i16(&mut self) -> Result<i16, DecodeError> {
        self.claim_bytes_read(2)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 2];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => i16::from_le_bytes(buf),
                    Endian::Big => i16::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => {
                let u = self.read_varint_u16_with_expected(IntegerType::I16)?;
                Ok(unzigzag_i16(u))
            }
        }
    }

    pub fn read_i32(&mut self) -> Result<i32, DecodeError> {
        self.claim_bytes_read(4)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 4];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => i32::from_le_bytes(buf),
                    Endian::Big => i32::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => {
                let u = self.read_varint_u32_with_expected(IntegerType::I32)?;
                Ok(unzigzag_i32(u))
            }
        }
    }

    pub fn read_i64(&mut self) -> Result<i64, DecodeError> {
        self.claim_bytes_read(8)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 8];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => i64::from_le_bytes(buf),
                    Endian::Big => i64::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => {
                // Node #115 signed scalar (`node115-signed-scalar`): fast path reports
                // expected=I32(8), slow path reports expected=I64(9), found=I128(10)/Reserved(12).
                let u = self.read_varint_signed_u64()?;
                Ok(unzigzag_i64(u))
            }
        }
    }

    pub fn read_i128(&mut self) -> Result<i128, DecodeError> {
        self.claim_bytes_read(16)?;
        match self.config.int_encoding {
            IntEncoding::Fixed => {
                let mut buf = [0u8; 16];
                self.reader.read(&mut buf)?;
                Ok(match self.config.endian {
                    Endian::Little => i128::from_le_bytes(buf),
                    Endian::Big => i128::from_be_bytes(buf),
                })
            }
            IntEncoding::Varint => {
                let u = self.read_varint_u128_with_expected(IntegerType::I128)?;
                Ok(unzigzag_i128(u))
            }
        }
    }

    pub fn read_isize(&mut self) -> Result<isize, DecodeError> {
        let v = self.read_i64()?;
        isize::try_from(v).map_err(|_| DecodeError::OutsideUsizeRange(v as u64))
    }

    // Both #115 vector calls (0x5821b26, 0x5824591) use 0x5821250.
    // Reading usize directly would change invalid-marker diagnostics.
    fn read_vector_len(&mut self) -> Result<usize, DecodeError> {
        let len = self.read_u64()?;
        usize::try_from(len).map_err(|_| DecodeError::OutsideUsizeRange(len))
    }

    /// Hyperliquid fork byte-vector decoder verified at `0x5821b1c..0x5821da5`:
    /// 1. Reads varint `len: usize`
    /// 2. Calls `claim_bytes_read(len)` (LimitExceeded takes precedence!)
    /// 3. If backed by a slice and `remaining < len`, returns `DecodeError::InvalidBytesLength`
    ///    BEFORE allocating any heap memory.
    /// 4. Allocates and copies `len` bytes.
    pub fn decode_byte_vec(&mut self) -> Result<Vec<u8>, DecodeError> {
        let len = self.read_vector_len()?;
        self.claim_bytes_read(len)?;
        if let Some(remaining) = self.reader.remaining_len() {
            if remaining < len {
                return Err(DecodeError::InvalidBytesLength);
            }
            let mut buf = vec![0u8; len];
            self.reader.read(&mut buf)?;
            return Ok(buf);
        }
        let mut buf = Vec::new();
        let mut remaining = len;
        let mut chunk = [0u8; 8192];
        while remaining > 0 {
            let step = remaining.min(chunk.len());
            self.reader.read(&mut chunk[..step])?;
            buf.try_reserve(step)
                .map_err(|_| DecodeError::Other("allocation failed"))?;
            buf.extend_from_slice(&chunk[..step]);
            remaining -= step;
        }
        Ok(buf)
    }

    fn read_varint_u16(&mut self) -> Result<u16, DecodeError> {
        self.read_varint_u16_with_expected(IntegerType::U16)
    }

    fn read_varint_u16_with_expected(&mut self, expected: IntegerType) -> Result<u16, DecodeError> {
        let signed = matches!(expected, IntegerType::I16 | IntegerType::I32);
        let found_32 = if signed { IntegerType::I32 } else { IntegerType::U32 };
        let found_64 = if signed { IntegerType::I64 } else { IntegerType::U64 };
        let found_128 = if signed { IntegerType::I128 } else { IntegerType::U128 };
        if let Some(slice) = self.reader.peek_slice() {
            let slow = slice.len() <= 2;
            let Some(&marker) = slice.first() else {
                return Err(DecodeError::UnexpectedEnd { additional: 1 });
            };
            let (advance, res) = match marker {
                0..=250 => (1, Ok(u16::from(marker))),
                251 if slice.len() < 3 => (
                    usize::from(slow),
                    Err(DecodeError::UnexpectedEnd {
                        additional: 3 - slice.len(),
                    }),
                ),
                251 => {
                    let b = [slice[1], slice[2]];
                    let v = match self.config.endian {
                        Endian::Little => u16::from_le_bytes(b),
                        Endian::Big => u16::from_be_bytes(b),
                    };
                    (3, Ok(v))
                }
                252 => (
                    usize::from(slow),
                    Err(DecodeError::InvalidIntegerType {
                        expected,
                        found: found_32,
                    }),
                ),
                253 => (
                    usize::from(slow),
                    Err(DecodeError::InvalidIntegerType {
                        expected,
                        found: found_64,
                    }),
                ),
                254 => (
                    usize::from(slow),
                    Err(DecodeError::InvalidIntegerType {
                        expected,
                        found: found_128,
                    }),
                ),
                255 => (
                    usize::from(slow),
                    Err(DecodeError::InvalidIntegerType {
                        expected,
                        found: IntegerType::Reserved,
                    }),
                ),
            };
            if advance > 0 {
                self.reader.advance(advance);
            }
            return res;
        }
        let mut marker = [0u8; 1];
        self.reader.read(&mut marker)?;
        match marker[0] {
            0..=250 => Ok(u16::from(marker[0])),
            251 => {
                let mut b = [0u8; 2];
                self.reader.read(&mut b)?;
                Ok(match self.config.endian {
                    Endian::Little => u16::from_le_bytes(b),
                    Endian::Big => u16::from_be_bytes(b),
                })
            }
            252 => Err(DecodeError::InvalidIntegerType {
                expected,
                found: found_32,
            }),
            253 => Err(DecodeError::InvalidIntegerType {
                expected,
                found: found_64,
            }),
            254 => Err(DecodeError::InvalidIntegerType {
                expected,
                found: found_128,
            }),
            255 => Err(DecodeError::InvalidIntegerType {
                expected,
                found: IntegerType::Reserved,
            }),
        }
    }

    fn read_varint_u32(&mut self) -> Result<u32, DecodeError> {
        self.read_varint_u32_with_expected(IntegerType::U32)
    }

    /// Matches node #115 `0x5821150` (fast: `remaining > 4`) and `0x5822490` (slow: `remaining <= 4`).
    fn read_varint_u32_with_expected(&mut self, expected: IntegerType) -> Result<u32, DecodeError> {
        let signed = matches!(expected, IntegerType::I16 | IntegerType::I32);
        let found_64 = if signed { IntegerType::I64 } else { IntegerType::U64 };
        let found_128 = if signed { IntegerType::I128 } else { IntegerType::U128 };
        if let Some(slice) = self.reader.peek_slice() {
            let slow = slice.len() <= 4;
            let Some(&marker) = slice.first() else {
                return Err(DecodeError::UnexpectedEnd { additional: 1 });
            };
            let (advance, res) = match marker {
                0..=250 => (1, Ok(u32::from(marker))),
                251 if slice.len() < 3 => (
                    usize::from(slow),
                    Err(DecodeError::UnexpectedEnd {
                        additional: 3 - slice.len(),
                    }),
                ),
                251 => {
                    let b = [slice[1], slice[2]];
                    let v = match self.config.endian {
                        Endian::Little => u16::from_le_bytes(b),
                        Endian::Big => u16::from_be_bytes(b),
                    };
                    (3, Ok(u32::from(v)))
                }
                252 if slice.len() < 5 => (
                    usize::from(slow),
                    Err(DecodeError::UnexpectedEnd {
                        additional: 5 - slice.len(),
                    }),
                ),
                252 => {
                    let b = [slice[1], slice[2], slice[3], slice[4]];
                    let v = match self.config.endian {
                        Endian::Little => u32::from_le_bytes(b),
                        Endian::Big => u32::from_be_bytes(b),
                    };
                    (5, Ok(v))
                }
                253 => (
                    usize::from(slow),
                    Err(DecodeError::InvalidIntegerType {
                        expected,
                        found: found_64,
                    }),
                ),
                254 => (
                    usize::from(slow),
                    Err(DecodeError::InvalidIntegerType {
                        expected,
                        found: found_128,
                    }),
                ),
                255 => (
                    usize::from(slow),
                    Err(DecodeError::InvalidIntegerType {
                        expected,
                        found: IntegerType::Reserved,
                    }),
                ),
            };
            if advance > 0 {
                self.reader.advance(advance);
            }
            return res;
        }
        let mut marker = [0u8; 1];
        self.reader.read(&mut marker)?;
        match marker[0] {
            0..=250 => Ok(u32::from(marker[0])),
            251 => {
                let mut b = [0u8; 2];
                self.reader.read(&mut b)?;
                let v = match self.config.endian {
                    Endian::Little => u16::from_le_bytes(b),
                    Endian::Big => u16::from_be_bytes(b),
                };
                Ok(u32::from(v))
            }
            252 => {
                let mut b = [0u8; 4];
                self.reader.read(&mut b)?;
                Ok(match self.config.endian {
                    Endian::Little => u32::from_le_bytes(b),
                    Endian::Big => u32::from_be_bytes(b),
                })
            }
            253 => Err(DecodeError::InvalidIntegerType {
                expected,
                found: found_64,
            }),
            254 => Err(DecodeError::InvalidIntegerType {
                expected,
                found: found_128,
            }),
            255 => Err(DecodeError::InvalidIntegerType {
                expected,
                found: IntegerType::Reserved,
            }),
        }
    }

    /// Matches node #115 `0x5821250`/`0x58225c0` (`u64`) and `0x5821340`/`0x5822710` (`usize`).
    fn read_varint_u64(
        &mut self,
        expected_fast: IntegerType,
        expected_slow: IntegerType,
    ) -> Result<u64, DecodeError> {
        if let Some(slice) = self.reader.peek_slice() {
            let slow = slice.len() <= 8;
            let Some(&marker) = slice.first() else {
                return Err(DecodeError::UnexpectedEnd { additional: 1 });
            };
            let (advance, res) = if marker < 251 {
                (1, Ok(u64::from(marker)))
            } else {
                match marker {
                    251..=253 => {
                        let width = match marker {
                            251 => 3,
                            252 => 5,
                            _ => 9,
                        };
                        if slice.len() < width {
                            (
                                usize::from(slow),
                                Err(DecodeError::UnexpectedEnd {
                                    additional: width - slice.len(),
                                }),
                            )
                        } else {
                            let val =
                                decode_endian_u64(&slice[1..width], width - 1, self.config.endian);
                            (width, Ok(val))
                        }
                    }
                    254 => (
                        usize::from(slow),
                        Err(DecodeError::InvalidIntegerType {
                            expected: if slow { expected_slow } else { expected_fast },
                            found: IntegerType::U128,
                        }),
                    ),
                    _ => (
                        usize::from(slow),
                        Err(DecodeError::InvalidIntegerType {
                            expected: if slow { expected_slow } else { expected_fast },
                            found: IntegerType::Reserved,
                        }),
                    ),
                }
            };
            if advance > 0 {
                self.reader.advance(advance);
            }
            return res;
        }
        let mut marker = [0u8; 1];
        self.reader.read(&mut marker)?;
        if marker[0] < 251 {
            return Ok(u64::from(marker[0]));
        }
        let payload_len = match marker[0] {
            251 => 2,
            252 => 4,
            253 => 8,
            254 => {
                return Err(DecodeError::InvalidIntegerType {
                    expected: expected_slow,
                    found: IntegerType::U128,
                });
            }
            _ => {
                return Err(DecodeError::InvalidIntegerType {
                    expected: expected_slow,
                    found: IntegerType::Reserved,
                });
            }
        };
        let mut buf = [0u8; 8];
        self.reader.read(&mut buf[..payload_len])?;
        Ok(decode_endian_u64(
            &buf[..payload_len],
            payload_len,
            self.config.endian,
        ))
    }

    fn read_varint_signed_u64(&mut self) -> Result<u64, DecodeError> {
        if let Some(slice) = self.reader.peek_slice() {
            let slow = slice.len() <= 8;
            let Some(&marker) = slice.first() else {
                return Err(DecodeError::UnexpectedEnd { additional: 1 });
            };
            let (advance, res) = if marker < 251 {
                (1, Ok(u64::from(marker)))
            } else {
                match marker {
                    251..=253 => {
                        let width = match marker {
                            251 => 3,
                            252 => 5,
                            _ => 9,
                        };
                        if slice.len() < width {
                            (
                                usize::from(slow),
                                Err(DecodeError::UnexpectedEnd {
                                    additional: width - slice.len(),
                                }),
                            )
                        } else {
                            let val =
                                decode_endian_u64(&slice[1..width], width - 1, self.config.endian);
                            (width, Ok(val))
                        }
                    }
                    254 => (
                        usize::from(slow),
                        Err(DecodeError::InvalidIntegerType {
                            expected: if slow {
                                IntegerType::I64
                            } else {
                                IntegerType::I32
                            },
                            found: IntegerType::I128,
                        }),
                    ),
                    _ => (
                        usize::from(slow),
                        Err(DecodeError::InvalidIntegerType {
                            expected: if slow {
                                IntegerType::I64
                            } else {
                                IntegerType::I32
                            },
                            found: IntegerType::Reserved,
                        }),
                    ),
                }
            };
            if advance > 0 {
                self.reader.advance(advance);
            }
            return res;
        }
        // Streaming reader: no slice to peek, so handle the marker directly. The unsigned
        // fallback would report marker 254 as found=U128, but a signed varint's 254 marker
        // means the value needs i128 (`node115-signed-scalar`): report found=I128, matching
        // the slice path above and the doc comment on `read_i64`. Expected stays the slow
        // value, the same convention the unsigned streaming fallback uses.
        let mut marker = [0u8; 1];
        self.reader.read(&mut marker)?;
        if marker[0] < 251 {
            return Ok(u64::from(marker[0]));
        }
        let payload_len = match marker[0] {
            251 => 2,
            252 => 4,
            253 => 8,
            254 => {
                return Err(DecodeError::InvalidIntegerType {
                    expected: IntegerType::I64,
                    found: IntegerType::I128,
                });
            }
            _ => {
                return Err(DecodeError::InvalidIntegerType {
                    expected: IntegerType::I64,
                    found: IntegerType::Reserved,
                });
            }
        };
        let mut buf = [0u8; 8];
        self.reader.read(&mut buf[..payload_len])?;
        Ok(decode_endian_u64(
            &buf[..payload_len],
            payload_len,
            self.config.endian,
        ))
    }

    fn read_varint_u128(&mut self) -> Result<u128, DecodeError> {
        self.read_varint_u128_with_expected(IntegerType::U128)
    }

    fn read_varint_u128_with_expected(
        &mut self,
        expected: IntegerType,
    ) -> Result<u128, DecodeError> {
        if let Some(slice) = self.reader.peek_slice() {
            let slow = slice.len() <= 16;
            let Some(&marker) = slice.first() else {
                return Err(DecodeError::UnexpectedEnd { additional: 1 });
            };
            let (advance, res) = if marker < 251 {
                (1, Ok(u128::from(marker)))
            } else {
                match marker {
                    251..=254 => {
                        let width = match marker {
                            251 => 3,
                            252 => 5,
                            253 => 9,
                            _ => 17,
                        };
                        if slice.len() < width {
                            (
                                usize::from(slow),
                                Err(DecodeError::UnexpectedEnd {
                                    additional: width - slice.len(),
                                }),
                            )
                        } else {
                            let val =
                                decode_endian_u128(&slice[1..width], width - 1, self.config.endian);
                            (width, Ok(val))
                        }
                    }
                    _ => (
                        usize::from(slow),
                        Err(DecodeError::InvalidIntegerType {
                            expected,
                            found: IntegerType::Reserved,
                        }),
                    ),
                }
            };
            if advance > 0 {
                self.reader.advance(advance);
            }
            return res;
        }
        let mut marker = [0u8; 1];
        self.reader.read(&mut marker)?;
        if marker[0] < 251 {
            return Ok(u128::from(marker[0]));
        }
        let payload_len = match marker[0] {
            251 => 2,
            252 => 4,
            253 => 8,
            254 => 16,
            _ => {
                return Err(DecodeError::InvalidIntegerType {
                    expected,
                    found: IntegerType::Reserved,
                });
            }
        };
        let mut buf = [0u8; 16];
        self.reader.read(&mut buf[..payload_len])?;
        Ok(decode_endian_u128(
            &buf[..payload_len],
            payload_len,
            self.config.endian,
        ))
    }
}

fn decode_endian_u64(payload: &[u8], payload_len: usize, endian: Endian) -> u64 {
    let mut bytes = [0u8; 8];
    match endian {
        Endian::Little => {
            bytes[..payload_len].copy_from_slice(payload);
            u64::from_le_bytes(bytes)
        }
        Endian::Big => {
            bytes[8 - payload_len..].copy_from_slice(payload);
            u64::from_be_bytes(bytes)
        }
    }
}

fn decode_endian_u128(payload: &[u8], payload_len: usize, endian: Endian) -> u128 {
    let mut bytes = [0u8; 16];
    match endian {
        Endian::Little => {
            bytes[..payload_len].copy_from_slice(payload);
            u128::from_le_bytes(bytes)
        }
        Endian::Big => {
            bytes[16 - payload_len..].copy_from_slice(payload);
            u128::from_be_bytes(bytes)
        }
    }
}

#[inline]
pub const fn unzigzag_i16(u: u16) -> i16 {
    ((u >> 1) as i16) ^ -((u & 1) as i16)
}

#[inline]
pub const fn unzigzag_i32(u: u32) -> i32 {
    ((u >> 1) as i32) ^ -((u & 1) as i32)
}

#[inline]
pub const fn unzigzag_i64(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

#[inline]
pub const fn unzigzag_i128(u: u128) -> i128 {
    ((u >> 1) as i128) ^ -((u & 1) as i128)
}

/// Wire decoding trait mirroring `bincode::Decode`.
pub trait Decode: Sized {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError>;

    /// Decode a length-prefixed sequence. Only octets use the blob path.
    fn decode_vec<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Vec<Self>, DecodeError> {
        decode_elements(decoder, core::mem::size_of::<Self>())
    }

    fn decode_array<R: Reader, const N: usize>(
        decoder: &mut DecoderImpl<R>,
    ) -> Result<[Self; N], DecodeError> {
        decoder.claim_container_read::<Self>(N)?;
        let elem_size = core::mem::size_of::<Self>();
        let mut items = Vec::with_capacity(N);
        for _ in 0..N {
            decoder.unclaim_bytes_read(elem_size);
            items.push(Self::decode(decoder)?);
        }
        let arr: [Self; N] = items
            .try_into()
            .unwrap_or_else(|_| unreachable!("bincode-fork::de::impls array length mismatch"));
        Ok(arr)
    }
}

fn decode_elements<T: Decode, R: Reader>(
    decoder: &mut DecoderImpl<R>,
    charge: usize,
) -> Result<Vec<T>, DecodeError> {
    decode_elements_with(decoder, charge, T::decode)
}

/// #115 0x5b56660: the signature (0x5821020), the header (0x59d5ea0), then the blobs. 0x5824c60 claims
/// one pointer per blob; 0x4e05f10 reads the bytes and then allocates the shared 40-byte cell.
impl Decode for crate::block_rows::BlobRow {
    fn decode<R: Reader>(d: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self {
            signature: BlockSignature::decode(d)?,
            header: BlockHeaderWire::decode(d)?,
            blobs: decode_elements_with(d, 8, |d| crate::ByteVec::decode(d).map(std::sync::Arc::new))?,
        })
    }

    fn decode_vec<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Vec<Self>, DecodeError> {
        // #115 0x5824570 charges its 0x190-byte row. This row keeps votes in vectors and is smaller.
        decode_elements(decoder, 0x190)
    }
}

/// The optional reply read by #115 0x4e05020: a presence octet, then rows through 0x5824570. The inverse of the
/// writer at 0x5823bc0.
pub fn decode_reply<R: Reader>(
    d: &mut DecoderImpl<R>,
) -> Result<Option<Vec<crate::block_rows::BlobRow>>, DecodeError> {
    decode_option(d, "core::option::Option<node::consensus::rpc::RpcResponse>")
}

fn decode_elements_with<T, R: Reader>(
    decoder: &mut DecoderImpl<R>,
    charge: usize,
    mut read: impl FnMut(&mut DecoderImpl<R>) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    let len = decoder.read_vector_len()?;
    decoder.claim_items(len, charge)?;
    // Bound local allocation by the actual Rust element size.
    let elem_size = core::mem::size_of::<T>();
    let cap = MAX_PREALLOCATION_SIZE
        .checked_div(elem_size)
        .map_or(0, |max_items| len.min(max_items));
    let mut vec = Vec::with_capacity(cap);
    for _ in 0..len {
        decoder.unclaim_bytes_read(charge);
        vec.push(read(decoder)?);
    }
    Ok(vec)
}

impl Decode for () {
    fn decode<R: Reader>(_decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(())
    }
}

impl Decode for bool {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match decoder.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(DecodeError::InvalidBooleanValue(other)),
        }
    }
}

impl Decode for u8 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_u8()
    }

    fn decode_vec<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Vec<Self>, DecodeError> {
        // #115 0x5821b64 checks the complete payload before allocation.
        // Keep bounded incremental reads when the available length is unknown.
        if decoder.reader().remaining_len().is_some() {
            decoder.decode_byte_vec()
        } else {
            decode_elements(decoder, core::mem::size_of::<Self>())
        }
    }

    fn decode_array<R: Reader, const N: usize>(
        decoder: &mut DecoderImpl<R>,
    ) -> Result<[Self; N], DecodeError> {
        // #115 0x5821430 and 0x58214b0 charge once before a single read.
        decoder.claim_bytes_read(N)?;
        let mut bytes = [0; N];
        decoder.reader_mut().read(&mut bytes)?;
        Ok(bytes)
    }
}

impl Decode for u16 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_u16()
    }
}

impl Decode for u32 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_u32()
    }
}

impl Decode for u64 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_u64()
    }
}

impl Decode for u128 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_u128()
    }
}

impl Decode for usize {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_usize()
    }
}

impl Decode for i8 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_i8()
    }
}

impl Decode for i16 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_i16()
    }
}

impl Decode for i32 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_i32()
    }
}

impl Decode for i64 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_i64()
    }
}

impl Decode for i128 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_i128()
    }
}

impl Decode for isize {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.read_isize()
    }
}

impl Decode for f32 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(4)?;
        let mut buf = [0u8; 4];
        decoder.reader_mut().read(&mut buf)?;
        Ok(match decoder.config().endian {
            Endian::Little => f32::from_le_bytes(buf),
            Endian::Big => f32::from_be_bytes(buf),
        })
    }
}

impl Decode for f64 {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.claim_bytes_read(8)?;
        let mut buf = [0u8; 8];
        decoder.reader_mut().read(&mut buf)?;
        Ok(match decoder.config().endian {
            Endian::Little => f64::from_le_bytes(buf),
            Endian::Big => f64::from_be_bytes(buf),
        })
    }
}

impl Decode for char {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let mut bytes = [0u8; 4];
        bytes[0] = decoder.read_u8()?;
        let width = utf8_char_width(bytes[0]);
        if width == 0 {
            return Err(DecodeError::InvalidCharEncoding(bytes));
        }
        if width > 1 {
            decoder.claim_bytes_read(width - 1)?;
            decoder.reader_mut().read(&mut bytes[1..width])?;
        }
        let s = core::str::from_utf8(&bytes[..width])
            .map_err(|_| DecodeError::InvalidCharEncoding(bytes))?;
        s.chars()
            .next()
            .ok_or(DecodeError::InvalidCharEncoding(bytes))
    }
}

const fn utf8_char_width(first: u8) -> usize {
    match first {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

impl Decode for ByteVec {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.decode_byte_vec().map(ByteVec)
    }
}

impl Decode for String {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let bytes = decoder.decode_byte_vec()?;
        String::from_utf8(bytes).map_err(|e| DecodeError::Utf8 {
            inner: e.utf8_error(),
        })
    }
}

impl<T: Decode> Decode for Vec<T> {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        T::decode_vec(decoder)
    }
}

impl<T: Decode, const N: usize> Decode for [T; N] {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        T::decode_array(decoder)
    }
}

impl<T: Decode> Decode for Option<T> {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decode_option(decoder, "Option")
    }
}

pub(crate) fn decode_option<T: Decode, R: Reader>(
    decoder: &mut DecoderImpl<R>,
    type_name: &'static str,
) -> Result<Option<T>, DecodeError> {
    decode_option_with(decoder, type_name, T::decode)
}

fn decode_option_with<T, R: Reader>(
    decoder: &mut DecoderImpl<R>,
    type_name: &'static str,
    read: impl FnOnce(&mut DecoderImpl<R>) -> Result<T, DecodeError>,
) -> Result<Option<T>, DecodeError> {
    match decoder.read_u8()? {
        0 => Ok(None),
        1 => read(decoder).map(Some),
        other => Err(DecodeError::UnexpectedVariant {
            type_name,
            allowed: &OPTION_VARIANTS,
            found: u32::from(other),
        }),
    }
}

impl<T: Decode, E: Decode> Decode for Result<T, E> {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match decoder.read_u32()? {
            0 => Ok(Ok(T::decode(decoder)?)),
            1 => Ok(Err(E::decode(decoder)?)),
            other => Err(DecodeError::UnexpectedVariant {
                type_name: "Result",
                allowed: &RESULT_VARIANTS,
                found: other,
            }),
        }
    }
}

// #115 0x2cd7660 converts each 0x232bd60 buffer to a boxed slice.
// The two descriptors together occupy the 32 bytes reserved at 0x232c181.
impl Decode for Box<[u8]> {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        decoder.decode_byte_vec().map(Vec::into_boxed_slice)
    }
}

impl<T: Decode> Decode for Box<T> {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        T::decode(decoder).map(Box::new)
    }
}

impl<K: Decode + Ord, V: Decode> Decode for BTreeMap<K, V> {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let len = decoder.read_usize()?;
        decoder.claim_container_read::<(K, V)>(len)?;
        let elem_size = core::mem::size_of::<(K, V)>();
        let mut map = BTreeMap::new();
        for _ in 0..len {
            decoder.unclaim_bytes_read(elem_size);
            let k = K::decode(decoder)?;
            let v = V::decode(decoder)?;
            map.insert(k, v);
        }
        Ok(map)
    }
}

impl<T: Decode + Ord> Decode for BTreeSet<T> {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let len = decoder.read_usize()?;
        decoder.claim_container_read::<T>(len)?;
        let elem_size = core::mem::size_of::<T>();
        let mut set = BTreeSet::new();
        for _ in 0..len {
            decoder.unclaim_bytes_read(elem_size);
            set.insert(T::decode(decoder)?);
        }
        Ok(set)
    }
}

impl Decode for Duration {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let secs = u64::decode(decoder)?;
        let nanos = u32::decode(decoder)?;
        if nanos >= 1_000_000_000 {
            return Err(DecodeError::InvalidDuration { secs, nanos });
        }
        Ok(Duration::new(secs, nanos))
    }
}

impl<A: Decode, B: Decode> Decode for (A, B) {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let a = A::decode(decoder)?;
        let b = B::decode(decoder)?;
        Ok((a, b))
    }
}

impl<A: Decode, B: Decode, C: Decode> Decode for (A, B, C) {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let a = A::decode(decoder)?;
        let b = B::decode(decoder)?;
        let c = C::decode(decoder)?;
        Ok((a, b, c))
    }
}

/// Streaming `std::io::Read` adapter matching `bincode::de::read::IoReader`.
pub struct IoReader<R> {
    inner: R,
}

impl<R> IoReader<R> {
    pub const fn new(inner: R) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Reader for IoReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), DecodeError> {
        let mut offset = 0usize;
        while offset < bytes.len() {
            match self.inner.read(&mut bytes[offset..]) {
                Ok(0) => {
                    return Err(DecodeError::UnexpectedEnd {
                        additional: bytes.len() - offset,
                    });
                }
                Ok(n) => offset += n,
                Err(inner) => {
                    return Err(DecodeError::Io {
                        inner,
                        additional: bytes.len() - offset,
                    });
                }
            }
        }
        Ok(())
    }
}

macro_rules! impl_decode_nonzero {
    ($nz:ty, $prim:ty, $tag:expr) => {
        impl Decode for $nz {
            fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
                let raw = <$prim>::decode(decoder)?;
                Self::new(raw).ok_or(DecodeError::NonZeroTypeIsZero {
                    non_zero_type: $tag,
                })
            }
        }
    };
}

impl_decode_nonzero!(NonZeroU8, u8, IntegerType::U8);
impl_decode_nonzero!(NonZeroU16, u16, IntegerType::U16);
impl_decode_nonzero!(NonZeroU32, u32, IntegerType::U32);
impl_decode_nonzero!(NonZeroU64, u64, IntegerType::U64);
impl_decode_nonzero!(NonZeroU128, u128, IntegerType::U128);
impl_decode_nonzero!(NonZeroUsize, usize, IntegerType::Usize);
impl_decode_nonzero!(NonZeroI8, i8, IntegerType::I8);
impl_decode_nonzero!(NonZeroI16, i16, IntegerType::I16);
impl_decode_nonzero!(NonZeroI32, i32, IntegerType::I32);
impl_decode_nonzero!(NonZeroI64, i64, IntegerType::I64);
impl_decode_nonzero!(NonZeroI128, i128, IntegerType::I128);
impl_decode_nonzero!(NonZeroIsize, isize, IntegerType::Isize);

impl Decode for CString {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let bytes = decoder.decode_byte_vec()?;
        CString::new(bytes).map_err(|err| DecodeError::CStringNulError {
            position: err.nul_position(),
        })
    }
}

impl Decode for SystemTime {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let duration = Duration::decode(decoder)?;
        UNIX_EPOCH
            .checked_add(duration)
            .ok_or(DecodeError::InvalidSystemTime { duration })
    }
}

#[cfg(all(test, target_arch = "x86_64", target_os = "linux"))]
#[test]
fn tcp_greeting_slice_state_matches_the_three_read_sites() {
    use std::mem::{offset_of, size_of};
    type State = DecoderImpl<SliceReader<'static>>;

    // 0x27000d1 initializes the reader for 0x2ce1590, which also calls
    // 0x2cd79c0 for both tags. The charge immediately follows the slice.
    assert_eq!(offset_of!(State, config), 0);
    assert_eq!(offset_of!(DecoderConfig, mode), 0);
    assert_eq!(size_of::<LimitMode>(), 4);
    assert_eq!(offset_of!(DecoderConfig, maximum), 8);
    assert_eq!(offset_of!(State, reader), 0x10);
    assert_eq!(offset_of!(State, bytes_read), 0x20);
    assert_eq!(size_of::<State>(), 0x28);

    for format in [crate::standard(), crate::legacy()] {
        for format in [format, format.with_big_endian()] {
            for limit in [Limit::NoLimit, Limit::Bytes(0), Limit::Bytes(u64::MAX)] {
                let config = Configuration { limit, ..format };
                let decoder = State::new(SliceReader::new(&[]), config);
                assert_eq!(decoder.config(), config);
                assert_eq!(decoder.bytes_read(), 0);
            }
        }
    }
}

impl Decode for node115_bulk_record_decoder::Record {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        // Both #115 calls at 0x5968872 and 0x596888a use the usize
        // diagnostic even though Record exposes two 64-bit words.
        let fields = [decoder.read_usize()? as u64, decoder.read_usize()? as u64];
        let bytes = <[u8; 2048]>::decode(decoder)?;
        Ok(Self { fields, bytes })
    }
}

impl Decode for node115_attachment_reader::Attachment {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let id = <[u8; 32]>::decode(decoder)?;
        let bytes = Vec::<u8>::decode(decoder)?.into();
        Ok(Self { id, bytes })
    }

    fn decode_vec<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Vec<Self>, DecodeError> {
        // #115 0x5824878 reserves 32 ID bytes and one pointer per row.
        // Our Arc<[u8]> also holds a length, which must not enter the budget.
        decode_elements(decoder, 40)
    }
}

/// Wire fields only. The recovery octet is unrestricted by the decoder.
#[derive(Debug, PartialEq, Eq)]
pub struct BlockSignature {
    pub limbs: [u64; 8],
    pub recovery: u8,
}

impl Decode for BlockSignature {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        // #115 0x5821033 and 0x5821066 each reserve four words. A single
        // [u64; 8] would reject short budgets before reading the first group.
        let mut limbs = [0; 8];
        for group in limbs.chunks_exact_mut(4) {
            decoder.claim_container_read::<u64>(4)?;
            for word in group {
                decoder.unclaim_bytes_read(8);
                *word = decoder.read_u64()?;
            }
        }
        Ok(Self {
            limbs,
            recovery: decoder.read_u8()?,
        })
    }
}

/// Wire order before the native vote map sorts or combines signers.
#[derive(Debug, PartialEq, Eq)]
pub struct QuorumWire {
    pub fields: [u64; 5],
    pub hash: [u8; 32],
    pub votes: Vec<([u8; 20], BlockSignature)>,
}

impl Decode for QuorumWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        // Five independent 0x5821250 calls at 0x5968d3c..=0x5968db8.
        // Reserving the array up front changes first-error precedence.
        let mut fields = [0; 5];
        for field in &mut fields {
            *field = decoder.read_u64()?;
        }
        let hash = <[u8; 32]>::decode(decoder)?;
        let votes = decode_elements(decoder, 96)?;
        Ok(Self {
            fields,
            hash,
            votes,
        })
    }
}

/// Timeout certificate input, including the independently counted quorum rows.
#[derive(Debug, PartialEq, Eq)]
pub struct TimeoutWire {
    pub field: u64,
    pub quorum: QuorumWire,
    pub votes: Vec<([u8; 20], u64, BlockSignature)>,
}

impl Decode for TimeoutWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Ok(Self {
            field: decoder.read_u64()?,
            quorum: QuorumWire::decode(decoder)?,
            votes: decode_elements(decoder, 104)?,
        })
    }
}

/// Header parent at #115 0x59d5f80. Only the timeout branch carries
/// a second, independently optional quorum certificate.
#[derive(Debug, PartialEq, Eq)]
pub enum BlockParentWire {
    Quorum(QuorumWire),
    Timeout {
        certificate: TimeoutWire,
        extra: Option<QuorumWire>,
    },
}

impl Decode for BlockParentWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match decoder.read_u32()? {
            0 => Ok(Self::Quorum(QuorumWire::decode(decoder)?)),
            1 => {
                let certificate = TimeoutWire::decode(decoder)?;
                let extra =
                    decode_option(decoder, "core::option::Option<node::consensus::types::Qc>")?;
                Ok(Self::Timeout { certificate, extra })
            }
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "BlockParent",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found,
            }),
        }
    }
}

/// Logical fields returned by #115 0x59d5ea0, before native allocation.
#[derive(Debug, PartialEq, Eq)]
pub struct BlockHeaderWire {
    pub address: [u8; 20],
    pub hashes: Vec<[u8; 32]>,
    pub packed_date: u32,
    pub second_of_day: u32,
    pub nanoseconds: u32,
    pub parent: BlockParentWire,
}

impl BlockHeaderWire {
    /// Supply the #115 0x1628f50 calendar constructor (zero means invalid).
    /// The caller owns the date implementation, e.g. node115_date_from_ce_days.
    pub fn decode_with_calendar<R: Reader>(
        decoder: &mut DecoderImpl<R>,
        date_from_ce_days: impl FnOnce(i32) -> u32,
    ) -> Result<Self, DecodeError> {
        let address = <[u8; 20]>::decode(decoder)?;
        let hashes = Vec::<[u8; 32]>::decode(decoder)?;
        let seconds = decoder.read_i64()?;
        let nanoseconds = decoder.read_u32()?;
        let invalid =
            || DecodeError::OtherString(format!("invalid time secs={seconds} nsecs={nanoseconds}"));
        let day = seconds.div_euclid(86_400) + 719_163;
        let day = i32::try_from(day).map_err(|_| invalid())?;
        let packed_date = date_from_ce_days(day);
        let second_of_day = seconds.rem_euclid(86_400) as u32;
        if packed_date == 0
            || nanoseconds >= 2_000_000_000
            || (nanoseconds >= 1_000_000_000 && second_of_day % 60 != 59)
        {
            return Err(invalid());
        }
        Ok(Self {
            address,
            hashes,
            packed_date,
            second_of_day,
            nanoseconds,
            parent: BlockParentWire::decode(decoder)?,
        })
    }
}

/// #115 0x4fbb010. The final QC is separate from the proof header's parent.
#[derive(Debug, PartialEq, Eq)]
pub struct CommitProofWire {
    pub signature: BlockSignature,
    pub header: BlockHeaderWire,
    pub quorum: QuorumWire,
}

/// Block prefix at 0x4fb7760, ending before any client attachments.
#[derive(Debug, PartialEq, Eq)]
pub struct BlockWire {
    pub signature: BlockSignature,
    pub header: BlockHeaderWire,
    pub commit_proof: Option<CommitProofWire>,
}

impl BlockWire {
    pub fn decode_with_calendar<R: Reader>(
        decoder: &mut DecoderImpl<R>,
        mut date_from_ce_days: impl FnMut(i32) -> u32,
    ) -> Result<Self, DecodeError> {
        let signature = BlockSignature::decode(decoder)?;
        let header = BlockHeaderWire::decode_with_calendar(decoder, &mut date_from_ce_days)?;
        let commit_proof = decode_option_with(
            decoder,
            "core::option::Option<node::consensus::client_block::CommitProof>",
            |d| {
                Ok(CommitProofWire {
                    signature: BlockSignature::decode(d)?,
                    header: BlockHeaderWire::decode_with_calendar(d, date_from_ce_days)?,
                    quorum: QuorumWire::decode(d)?,
                })
            },
        )?;
        Ok(Self {
            signature,
            header,
            commit_proof,
        })
    }
}

/// One ClientBlocks success row before the native Arc wrappers.
#[derive(Debug, PartialEq, Eq)]
pub struct ClientWire {
    pub block: BlockWire,
    pub attachments: Vec<node115_attachment_reader::Attachment>,
}

impl ClientWire {
    /// Begin at the vector length after both success discriminants.
    pub fn decode_payload_with_calendar<R: Reader>(
        decoder: &mut DecoderImpl<R>,
        mut date_from_ce_days: impl FnMut(i32) -> u32,
    ) -> Result<Vec<Self>, DecodeError> {
        // #115 0x5824f66 and 0x5825036 account for two pointers per
        // pending client, regardless of the Rust projection's inline size.
        decode_elements_with(decoder, 16, |d| {
            Ok(Self {
                block: BlockWire::decode_with_calendar(d, &mut date_from_ce_days)?,
                attachments: Vec::decode(d)?,
            })
        })
    }
}

/// Wire indices from the relative table at #115 VA 0x939f28.
/// A decoded server error is a valid response, even for a unit variant.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientBlocksErrorWire {
    Unit(u32),
    Pair { index: u32, fields: [u64; 2] },
}

impl Decode for ClientBlocksErrorWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let index = decoder.read_u32()?;
        match index {
            0 | 2..=4 => Ok(Self::Unit(index)),
            1 | 5 | 6 => Ok(Self::Pair {
                index,
                fields: [decoder.read_u64()?, decoder.read_u64()?],
            }),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "ClientBlocksError",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 6 },
                found,
            }),
        }
    }
}

impl ClientWire {
    /// #115 0x5aac93b, immediately after GossipRpcResponse tag zero.
    pub fn decode_result_with_calendar<R: Reader>(
        decoder: &mut DecoderImpl<R>,
        date_from_ce_days: impl FnMut(i32) -> u32,
    ) -> Result<Result<Vec<Self>, ClientBlocksErrorWire>, DecodeError> {
        match decoder.read_u32()? {
            0 => Ok(Ok(Self::decode_payload_with_calendar(
                decoder,
                date_from_ce_days,
            )?)),
            1 => Ok(Err(ClientBlocksErrorWire::decode(decoder)?)),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: concat!(
                    "core::result::Result<alloc::vec::Vec<node::consensus::verified::",
                    "Unverified<node::consensus::client_block::ClientBlock>>, ",
                    "node::nv_stream::ClientBlocksError>"
                ),
                allowed: &RESULT_VARIANTS,
                found,
            }),
        }
    }
}

/// Scalar order at #115 0x5aabd20. Units of the four fields are unresolved.
#[derive(Debug, PartialEq, Eq)]
pub struct GossipStatusWire {
    pub fields: [u64; 4],
    pub round: Option<u64>,
}

impl Decode for GossipStatusWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        // Each call charges separately, including on truncated records.
        let mut fields = [0; 4];
        for field in &mut fields {
            *field = decoder.read_u64()?;
        }
        let round = decode_option(
            decoder,
            "core::option::Option<l1::node_types::round::Round>",
        )?;
        Ok(Self { fields, round })
    }
}

impl Decode for node115_gossip_address_vector::Record {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        let found = decoder.read_u32()?;
        if found != 0 {
            return Err(DecodeError::UnexpectedVariant {
                type_name: "NodeIp",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 0 },
                found,
            });
        }
        // 0x5aaa528 loads four raw octets before the flag charge.
        let mut bytes = [0; 4];
        decoder.reader_mut().read(&mut bytes)?;
        Ok(Self {
            fixed: u32::from_le_bytes(bytes).into(),
            flag: bool::decode(decoder)?,
            value: decoder.read_usize()? as u64,
        })
    }
}

/// Logical #115 GossipRpcResponse, in wire tag order.
#[derive(Debug, PartialEq, Eq)]
pub enum GossipResponseWire {
    ClientBlocks(Result<Vec<ClientWire>, ClientBlocksErrorWire>),
    Addresses(Vec<node115_gossip_address_vector::Record>),
    Status(Option<GossipStatusWire>),
}

impl GossipResponseWire {
    /// Decode one prefix using the caller's calendar for nested block dates.
    pub fn decode_with_calendar<R: Reader>(
        decoder: &mut DecoderImpl<R>,
        date_from_ce_days: impl FnMut(i32) -> u32,
    ) -> Result<Self, DecodeError> {
        match decoder.read_u32()? {
            0 => ClientWire::decode_result_with_calendar(decoder, date_from_ce_days)
                .map(Self::ClientBlocks),
            1 => decode_elements(decoder, 24).map(Self::Addresses),
            2 => decode_option(
                decoder,
                "core::option::Option<node::gossip_rpc::GossipStatus>",
            )
            .map(Self::Status),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "GossipRpcResponse",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
                found,
            }),
        }
    }
}

/// Caller result after the address wrapper at #115 0x5aac901.
#[derive(Debug, PartialEq, Eq)]
pub enum GossipResponse {
    ClientBlocks(Result<Vec<ClientWire>, ClientBlocksErrorWire>),
    Addresses(crate::peers::PeerSet),
    Status(Option<GossipStatusWire>),
}

impl GossipResponse {
    /// Decode one response with the same budget and calendar as the wire view.
    pub fn decode_with_calendar<R: Reader>(
        decoder: &mut DecoderImpl<R>,
        date_from_ce_days: impl FnMut(i32) -> u32,
    ) -> Result<Self, DecodeError> {
        match GossipResponseWire::decode_with_calendar(decoder, date_from_ce_days)? {
            GossipResponseWire::ClientBlocks(result) => Ok(Self::ClientBlocks(result)),
            GossipResponseWire::Status(status) => Ok(Self::Status(status)),
            GossipResponseWire::Addresses(rows) => {
                let peers = rows
                    .into_iter()
                    .map(|row| crate::peers::Peer {
                        key: (row.fixed as u32).to_le_bytes(),
                        value: row.value,
                        flag: row.flag,
                    })
                    .collect();
                Ok(Self::Addresses(crate::peers::PeerSet::from_wire(peers)))
            }
        }
    }
}

/// Request prefix at #115 0x5aac6a0. Only tag zero carries two scalars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipRpcRequest {
    ClientBlocks { first: u64, second: u64 },
    Peers,
    Status,
}

impl Decode for GossipRpcRequest {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        match decoder.read_u32()? {
            0 => Ok(Self::ClientBlocks {
                first: decoder.read_u64()?,
                second: decoder.read_u64()?,
            }),
            1 => Ok(Self::Peers),
            2 => Ok(Self::Status),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "GossipRpcRequest",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
                found,
            }),
        }
    }
}

/// ClientBlockWireOrTx at #115 0x4eff5f0. Replay distinguishes an
/// absent attachment owner from a present vector containing no rows.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplayWire {
    Block {
        block: Box<BlockWire>,
        attachments: Option<Vec<node115_attachment_reader::Attachment>>,
    },
    Tx(Vec<u8>),
}

impl ReplayWire {
    pub fn decode_with_calendar<R: Reader>(
        decoder: &mut DecoderImpl<R>,
        date_from_ce_days: impl FnMut(i32) -> u32,
    ) -> Result<Self, DecodeError> {
        match decoder.read_u32()? {
            0 => Ok(Self::Block {
                block: Box::new(BlockWire::decode_with_calendar(decoder, date_from_ce_days)?),
                attachments: decode_option_with(
                    decoder,
                    concat!(
                        "core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(",
                        "l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>"
                    ),
                    Vec::decode,
                )?,
            }),
            1 => decoder.decode_byte_vec().map(Self::Tx),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "ClientBlockWireOrTx",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
                found,
            }),
        }
    }
}

impl Decode for BlockHeaderWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Self::decode_with_calendar(decoder, crate::calendar::packed_date)
    }
}

impl Decode for BlockWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Self::decode_with_calendar(decoder, crate::calendar::packed_date)
    }
}

impl Decode for GossipResponseWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Self::decode_with_calendar(decoder, crate::calendar::packed_date)
    }
}

impl Decode for GossipResponse {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Self::decode_with_calendar(decoder, crate::calendar::packed_date)
    }
}

impl Decode for ReplayWire {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R>) -> Result<Self, DecodeError> {
        Self::decode_with_calendar(decoder, crate::calendar::packed_date)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ByteVec, encode_to_vec, standard};
    use std::{ffi::CString, io::Cursor};

    #[test]
    fn decode_byte_vec_on_io_reader_rejects_huge_len_without_oom_or_panic() {
        // Varint u64 = 1 << 63 (exceeds isize::MAX) followed by EOF.
        let huge = [253u8, 0, 0, 0, 0, 0, 0, 0, 0x80];

        let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&huge[..])), standard());
        assert!(matches!(
            String::decode(&mut dec),
            Err(DecodeError::UnexpectedEnd { .. })
        ));

        let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&huge[..])), standard());
        assert!(matches!(
            ByteVec::decode(&mut dec),
            Err(DecodeError::UnexpectedEnd { .. })
        ));

        let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&huge[..])), standard());
        assert!(matches!(
            Box::<[u8]>::decode(&mut dec),
            Err(DecodeError::UnexpectedEnd { .. })
        ));

        let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&huge[..])), standard());
        assert!(matches!(
            CString::decode(&mut dec),
            Err(DecodeError::UnexpectedEnd { .. })
        ));

        // Round-trip a multi-chunk (> 16 KiB) string over IoReader.
        let payload = "a".repeat(20_000);
        let encoded = encode_to_vec(&payload, standard()).unwrap();
        let mut dec = DecoderImpl::new(IoReader::new(Cursor::new(&encoded[..])), standard());
        assert_eq!(String::decode(&mut dec).unwrap(), payload);

        // Limit::Bytes still fails with LimitExceeded before reading payload bytes.
        let mut dec = DecoderImpl::new(
            IoReader::new(Cursor::new(&huge[..])),
            standard().with_limit_bytes(64),
        );
        assert_eq!(String::decode(&mut dec), Err(DecodeError::LimitExceeded));
    }
}
