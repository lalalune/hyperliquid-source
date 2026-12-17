//! MessagePack decoding of the chain enum as node #115 performs it for the Locus `chn` field.
//!
//! [`decode_chain_msgpack`] models `0x2f35c20`, the `enum Chain` decoder that the Locus decoder
//! `0x332c430` calls for `chn` (map arm `0x332d195`, array element 5 `0x332f373`), with the
//! identifier path it reaches (`0x3183e50`; name visitors `0x4682610`/`0x4682470`; integer
//! dispatch `0x14ba160`). [`byte_payload_chain`] models `0x467f840`, the element-5 decoder of the
//! byte-payload visitor `0x2fc21d0`, which rejects every byte. Both are checked against vectors
//! emulated from the #115 bytes (`research/work-items/RE-015-node115-chain-decode-emulation`).
//! See [`decode_chain_msgpack_with_depth`] for the identifier depth budget. Allocation failure is outside the model.

use crate::ChainName;
use core::num::NonZeroU16;
use alloc::{string::String, vec::Vec};

/// The value an `invalid type` or `invalid value` error reports (serde `Unexpected`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Unexpected {
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Unit,
    NewtypeStruct,
    Seq,
    Map,
}

/// How the input ran out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Eof {
    /// A marker, length or scalar read: the static "failed to fill whole buffer" error, and the
    /// reader is left at the end of the input.
    ReadExact,
    /// A string or binary body longer than the rest of the input: a bare `UnexpectedEof`, and
    /// nothing more is consumed.
    Body,
}

/// Decode failures, in the order of the target's error discriminants (see [`Self::tag`]).
#[derive(Clone, Debug, PartialEq)]
pub enum ChainDecodeError {
    /// No marker byte left.
    MarkerRead,
    /// The input ended inside a length, scalar or body.
    DataRead(Eof),
    /// A marker that cannot appear here: the value of a one-entry map is not nil, or the
    /// reserved marker `0xc1`. Holds the marker byte that was read.
    TypeMismatch(u8),
    /// A map whose entry count is not 1.
    LengthMismatch(u32),
    /// A name that is not a variant; binary input is converted lossily to UTF-8 first.
    UnknownVariant(Vec<u8>),
    /// An unsigned index above 3 (`invalid value`).
    InvalidIndex(u64),
    /// Any other kind of value (`invalid type`).
    InvalidType(Unexpected),
    /// A string marker whose body is not UTF-8 (the bytes visitor rejected it as well).
    Utf8 { valid_up_to: usize, error_len: Option<u8> },
    /// Entering a sequence, map or extension identifier exhausted the depth budget.
    DepthLimit,
}

impl ChainDecodeError {
    /// First byte of the error value the target writes (the success value uses 9).
    pub const fn tag(&self) -> u8 {
        match self {
            Self::MarkerRead => 0,
            Self::DataRead(_) => 1,
            Self::TypeMismatch(_) => 2,
            Self::LengthMismatch(_) => 4,
            Self::UnknownVariant(_) | Self::InvalidIndex(_) | Self::InvalidType(_) => 6,
            Self::Utf8 { .. } => 7,
            Self::DepthLimit => 8,
        }
    }
}

/// The marker as a type-mismatch error stores it: the discriminant byte is the marker byte, or the
/// first byte of its range for the five fix ranges, which also carry a payload byte.
pub const fn marker_parts(marker: u8) -> (u8, Option<u8>) {
    match marker {
        0x00..=0x7f => (0x00, Some(marker)),
        0x80..=0x8f => (0x80, Some(marker & 0x0f)),
        0x90..=0x9f => (0x90, Some(marker & 0x0f)),
        0xa0..=0xbf => (0xa0, Some(marker & 0x1f)),
        0xe0..=0xff => (0xe0, Some(marker)),
        _ => (marker, None),
    }
}

/// `0x467f840`: every byte is rejected as `invalid type: Unsigned(byte), expected enum Chain`.
pub fn byte_payload_chain(byte: u8) -> Result<ChainName, ChainDecodeError> {
    Err(ChainDecodeError::InvalidType(Unexpected::Unsigned(u64::from(byte))))
}

/// `0x2f35c20` over `input`: the result and the number of bytes the reader consumed.
pub fn decode_chain_msgpack(input: &[u8]) -> (Result<ChainName, ChainDecodeError>, usize) {
    let (result, used, _) = decode_chain_msgpack_with_depth(input, NonZeroU16::new(1024).unwrap());
    (result, used)
}

/// Decode with the caller's nonzero budget at reader offset +0x22. Returns the
/// result, bytes consumed and remaining budget, including on error. The outer
/// one-entry enum map does not itself spend depth. Zero on entry would take
/// a checked subtraction failure in the target on a container identifier.
pub fn decode_chain_msgpack_with_depth(
    input: &[u8],
    depth: NonZeroU16,
) -> (Result<ChainName, ChainDecodeError>, usize, u16) {
    let mut reader = Reader { input, at: 0, depth: depth.get() };
    let result = reader.chain();
    (result, reader.at, reader.depth)
}

struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    depth: u16,
}

impl<'a> Reader<'a> {
    fn left(&self) -> usize {
        self.input.len() - self.at
    }

    fn marker(&mut self) -> Result<u8, ChainDecodeError> {
        let byte = *self.input.get(self.at).ok_or(ChainDecodeError::MarkerRead)?;
        self.at += 1;
        Ok(byte)
    }

    /// Big-endian unsigned read of `width` bytes.
    fn exact(&mut self, width: usize) -> Result<u64, ChainDecodeError> {
        if self.left() < width {
            self.at = self.input.len();
            return Err(ChainDecodeError::DataRead(Eof::ReadExact));
        }
        let bytes = &self.input[self.at..self.at + width];
        self.at += width;
        Ok(bytes.iter().fold(0, |value, &byte| value << 8 | u64::from(byte)))
    }

    fn body(&mut self, len: u64) -> Result<&'a [u8], ChainDecodeError> {
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| len <= self.left())
            .ok_or(ChainDecodeError::DataRead(Eof::Body))?;
        let body = &self.input[self.at..self.at + len];
        self.at += len;
        Ok(body)
    }

    fn chain(&mut self) -> Result<ChainName, ChainDecodeError> {
        let marker = self.marker()?;
        let entries = match marker {
            0x80..=0x8f => u64::from(marker & 0x0f),
            0xde => self.exact(2)?,
            0xdf => self.exact(4)?,
            _ => return self.identifier(marker),
        };
        if entries != 1 {
            return Err(ChainDecodeError::LengthMismatch(entries as u32));
        }
        let key = self.marker()?;
        let chain = self.identifier(key)?;
        match self.marker()? {
            0xc0 => Ok(chain),
            other => Err(ChainDecodeError::TypeMismatch(other)),
        }
    }

    // 0x3183e50 checks depth after the length, before visiting the payload.
    // Only one identifier is visited per decode. Map and sequence errors
    // bypass the increment at 0x3184473. Extensions restore at 0x31843d0.
    fn reject_container(&mut self, kind: Unexpected) -> Result<ChainName, ChainDecodeError> {
        self.depth -= 1;
        if self.depth == 0 {
            return Err(ChainDecodeError::DepthLimit);
        }
        if matches!(kind, Unexpected::NewtypeStruct) {
            self.depth += 1;
        }
        Err(ChainDecodeError::InvalidType(kind))
    }

    fn identifier(&mut self, marker: u8) -> Result<ChainName, ChainDecodeError> {
        use ChainDecodeError::{InvalidType, TypeMismatch};
        let signed = |value: i64| -> Result<ChainName, ChainDecodeError> { Err(InvalidType(Unexpected::Signed(value))) };
        match marker {
            0x00..=0x7f => index(u64::from(marker)),
            0xcc..=0xcf => {
                let value = self.exact(1 << (marker - 0xcc))?;
                index(value)
            }
            0xe0..=0xff => signed(i64::from(marker as i8)),
            0xd0 => signed(i64::from(self.exact(1)? as u8 as i8)),
            0xd1 => signed(i64::from(self.exact(2)? as u16 as i16)),
            0xd2 => signed(i64::from(self.exact(4)? as u32 as i32)),
            0xd3 => signed(self.exact(8)? as i64),
            0xa0..=0xbf => {
                let body = self.body(u64::from(marker & 0x1f))?;
                name_str(body)
            }
            0xd9..=0xdb => {
                let len = self.exact(1 << (marker - 0xd9))?;
                let body = self.body(len)?;
                name_str(body)
            }
            0xc4..=0xc6 => {
                let len = self.exact(1 << (marker - 0xc4))?;
                let body = self.body(len)?;
                name_bytes(body)
            }
            0xc0 => Err(InvalidType(Unexpected::Unit)),
            0xc2 | 0xc3 => Err(InvalidType(Unexpected::Bool(marker == 0xc3))),
            0xca => {
                let bits = self.exact(4)? as u32;
                Err(InvalidType(Unexpected::Float(f64::from(f32::from_bits(bits)))))
            }
            0xcb => Err(InvalidType(Unexpected::Float(f64::from_bits(self.exact(8)?)))),
            // sequences, maps and extensions: the length is read, the contents are not
            0x90..=0x9f => self.reject_container(Unexpected::Seq),
            0xdc | 0xdd => {
                self.exact(2 << (marker - 0xdc))?;
                self.reject_container(Unexpected::Seq)
            }
            0x80..=0x8f => self.reject_container(Unexpected::Map),
            0xde | 0xdf => {
                self.exact(2 << (marker - 0xde))?;
                self.reject_container(Unexpected::Map)
            }
            0xd4..=0xd8 => self.reject_container(Unexpected::NewtypeStruct),
            0xc7..=0xc9 => {
                self.exact(1 << (marker - 0xc7))?;
                self.reject_container(Unexpected::NewtypeStruct)
            }
            0xc1 => Err(TypeMismatch(marker)),
        }
    }
}

fn index(value: u64) -> Result<ChainName, ChainDecodeError> {
    u8::try_from(value)
        .ok()
        .and_then(ChainName::from_tag)
        .ok_or(ChainDecodeError::InvalidIndex(value))
}

/// String body: names are matched exactly; a body that is not UTF-8 goes to the bytes visitor, and
/// when that rejects it too the UTF-8 error is reported.
fn name_str(body: &[u8]) -> Result<ChainName, ChainDecodeError> {
    match core::str::from_utf8(body) {
        Ok(_) => ChainName::from_bytes(body).ok_or_else(|| ChainDecodeError::UnknownVariant(body.to_vec())),
        Err(error) => ChainName::from_bytes(body).ok_or(ChainDecodeError::Utf8 {
            valid_up_to: error.valid_up_to(),
            error_len: error.error_len().map(|len| len as u8),
        }),
    }
}

/// Binary body: names are matched exactly; the unknown-variant name is the lossy UTF-8 text.
fn name_bytes(body: &[u8]) -> Result<ChainName, ChainDecodeError> {
    ChainName::from_bytes(body)
        .ok_or_else(|| ChainDecodeError::UnknownVariant(String::from_utf8_lossy(body).into_owned().into_bytes()))
}
