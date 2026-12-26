//! Clean-room `#![forbid(unsafe_code)]` MessagePack marker/map-length encoder
//! helper module for node #115 FDE `0x50b4430..0x50b45eb` (`443 B`).
//!
//! All crate, type, field, and function names below are clean-room descriptive
//! placeholders grounded in observed layouts, wire bytes (`0x82`), and call
//! edges, not recovered private identifiers.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use std::io::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    FixPos(u8),
    FixMap(u8),
    FixArray(u8),
    FixStr(u8),
    Null,
    Reserved,
    False,
    True,
    Bin8,
    Bin16,
    Bin32,
    Ext8,
    Ext16,
    Ext32,
    F32,
    F64,
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    FixExt1,
    FixExt2,
    FixExt4,
    FixExt8,
    FixExt16,
    Str8,
    Str16,
    Str32,
    Array16,
    Array32,
    Map16,
    Map32,
    FixNeg(i8),
}

impl Marker {
    #[inline]
    pub fn to_u8(self) -> u8 {
        match self {
            Marker::FixMap(v) => 0x80 | (v & 0x0f),
            Marker::Map16 => 0xde,
            Marker::Map32 => 0xdf,
            _ => 0,
        }
    }
}

#[derive(Debug)]
pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

struct MarkerWriteError(io::Error);

impl From<io::Error> for MarkerWriteError {
    #[cold]
    fn from(err: io::Error) -> Self {
        Self(err)
    }
}

impl From<MarkerWriteError> for ValueWriteError {
    #[inline]
    fn from(err: MarkerWriteError) -> Self {
        Self::InvalidMarkerWrite(err.0)
    }
}

pub trait RmpWrite {
    #[inline]
    fn write_u8(&mut self, val: u8) -> io::Result<()> {
        let buf = [val];
        self.write_bytes(&buf)
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<()>;
}

impl<W: Write> RmpWrite for W {
    #[inline]
    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<()> {
        self.write_all(buf)
    }
}

fn write_marker<W: RmpWrite>(wr: &mut W, marker: Marker) -> Result<(), MarkerWriteError> {
    wr.write_u8(marker.to_u8()).map_err(MarkerWriteError)
}

pub fn write_map_len<W: RmpWrite>(wr: &mut W, len: u32) -> Result<Marker, ValueWriteError> {
    let marker = if len < 16 {
        Marker::FixMap(len as u8)
    } else if u16::try_from(len).is_ok() {
        Marker::Map16
    } else {
        Marker::Map32
    };
    write_marker(wr, marker)?;
    if marker == Marker::Map16 {
        wr.write_bytes(&(len as u16).to_be_bytes())
            .map_err(ValueWriteError::InvalidDataWrite)?;
    } else if marker == Marker::Map32 {
        wr.write_bytes(&len.to_be_bytes())
            .map_err(ValueWriteError::InvalidDataWrite)?;
    }
    Ok(marker)
}
