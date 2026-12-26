//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x50b4430..0x50b45eb` (`443 B`, FDE index `99349`, `LSDA = None`).
//!
//! Reconstructs the MessagePack (`rmp_serde`) struct serializer for the
//! two-field EVM log reference record (`"address"` + `"data"`) on a borrowed
//! fallible byte-vector buffer. All crate, type, field, and function names are
//! clean-room descriptive placeholders grounded in observed layouts, wire
//! bytes, `.rodata` key literals, and call edges, not recovered private
//! identifiers.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

use core::hint::black_box;
use std::io::{self, Write};

use evm_rpc_log_rmp_ser_50b4430::{write_map_len, Marker, ValueWriteError};

#[derive(Debug)]
pub enum RmpEncodeError {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    InvalidDataModel(&'static str),
    DepthLimitExceeded,
    Syntax(String),
}

impl From<ValueWriteError> for RmpEncodeError {
    #[inline]
    fn from(e: ValueWriteError) -> Self {
        RmpEncodeError::InvalidValueWrite(e)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum StructMode {
    Tuple = 0,
    Map = 1,
    MapCompact = 2,
}

#[repr(transparent)]
pub struct Buffer(pub Vec<u8>);

impl Write for Buffer {
    #[inline]
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.write_all(b)?;
        Ok(b.len())
    }

    #[inline]
    fn write_all(&mut self, b: &[u8]) -> io::Result<()> {
        self.0
            .try_reserve(b.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(b);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[repr(C)]
pub struct RmpSerializer<'a> {
    pub wr: &'a mut Buffer,
    pub pad: [u8; 3],
    pub mode: StructMode,
}

pub struct Address(pub [u8; 20]);
pub struct LogData(pub [u8; 64]);

#[repr(C)]
pub struct LogRef<'a> {
    pub address: &'a Address,
    pub data: &'a LogData,
}

const _: () = {
    assert!(core::mem::size_of::<RmpEncodeError>() == 24);
    assert!(core::mem::size_of::<Result<(), RmpEncodeError>>() == 24);
    assert!(core::mem::size_of::<LogRef<'static>>() == 16);
    assert!(core::mem::size_of::<RmpSerializer<'static>>() == 16);
};

#[inline(always)]
fn call_boundary() {
    assert!(black_box(true));
}

/// Stand-in for `0x57ceba0` (`node115-rmp-encode-57ceba0`).
#[inline(never)]
fn write_array_len(ser: &mut RmpSerializer<'_>, len: u32) -> Result<Marker, ValueWriteError> {
    call_boundary();
    black_box((ser, len));
    black_box(Ok(Marker::FixArray(2)))
}

/// Stand-in for `0x57cf860` (`node115-rmp-encode-57cf860`).
#[inline(never)]
fn write_str(ser: &mut RmpSerializer<'_>, s: &str) -> Result<(), ValueWriteError> {
    call_boundary();
    black_box((ser, s));
    black_box(Ok(()))
}

/// Stand-in for `0x4e2e850` (`node115-evm-blockw-4e2e850`).
#[inline(never)]
fn serialize_address(addr: &Address, ser: &mut RmpSerializer<'_>) -> Result<(), RmpEncodeError> {
    call_boundary();
    black_box((addr, ser));
    black_box(Ok(()))
}

/// Stand-in for `0x5ae4880` (`node115-i3917-logdata-5ae4880`).
#[inline(never)]
fn serialize_log_data(data: &LogData, ser: &mut RmpSerializer<'_>) -> Result<(), RmpEncodeError> {
    call_boundary();
    black_box((data, ser));
    black_box(Ok(()))
}

#[inline]
fn serialize_struct_start<'a, 'b>(
    ser: &'a mut RmpSerializer<'b>,
    len: usize,
) -> Result<&'a mut RmpSerializer<'b>, RmpEncodeError> {
    if ser.mode == StructMode::Tuple {
        write_array_len(ser, len as u32)?;
    } else {
        write_map_len(&mut ser.wr, len as u32)?;
    }
    Ok(ser)
}

#[inline]
fn serialize_field<T, F>(
    ser: &mut RmpSerializer<'_>,
    key: &'static str,
    value: &T,
    f: F,
) -> Result<(), RmpEncodeError>
where
    F: FnOnce(&T, &mut RmpSerializer<'_>) -> Result<(), RmpEncodeError>,
{
    if ser.mode == StructMode::Map {
        write_str(ser, key)?;
    }
    f(value, ser)
}

#[inline(never)]
pub fn serialize_log_rmp(
    val: &LogRef<'_>,
    ser: &mut RmpSerializer<'_>,
) -> Result<(), RmpEncodeError> {
    let state = serialize_struct_start(ser, 2)?;
    serialize_field(state, "address", val.address, serialize_address)?;
    serialize_field(state, "data", val.data, serialize_log_data)?;
    Ok(())
}

fn main() {
    let mut v = Buffer(Vec::new());
    let mut s = RmpSerializer {
        wr: &mut v,
        pad: [0; 3],
        mode: StructMode::Map,
    };
    let a = Address([0; 20]);
    let d = LogData([0; 64]);
    let lr = LogRef {
        address: &a,
        data: &d,
    };
    let _ = black_box(write_array_len(black_box(&mut s), black_box(3)));
    let f: fn(&LogRef<'_>, &mut RmpSerializer<'_>) -> Result<(), RmpEncodeError> =
        black_box(serialize_log_rmp);
    let _ = black_box(f(black_box(&lr), black_box(&mut s)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn serializer_and_logref_offsets_match_binary() {
        assert_eq!(offset_of!(RmpSerializer<'static>, wr), 0x00);
        assert_eq!(offset_of!(RmpSerializer<'static>, mode), 0x0b);
        assert_eq!(offset_of!(LogRef<'static>, address), 0x00);
        assert_eq!(offset_of!(LogRef<'static>, data), 0x08);
    }

    #[test]
    fn error_and_result_sizes_match_binary() {
        assert_eq!(size_of::<ValueWriteError>(), 16);
        assert_eq!(size_of::<RmpEncodeError>(), 24);
        assert_eq!(size_of::<Result<(), RmpEncodeError>>(), 24);
    }

    #[test]
    fn write_map_len_emits_fixmap_0x82_for_two_fields() {
        let mut buf = Buffer(Vec::new());
        let m = write_map_len(&mut buf, 2).expect("write_map_len(2)");
        assert_eq!(m, Marker::FixMap(2));
        assert_eq!(buf.0, vec![0x82]);
    }

    #[test]
    fn serialize_log_rmp_writes_fixmap_marker_in_map_mode() {
        let mut buf = Buffer(Vec::new());
        let mut ser = RmpSerializer {
            wr: &mut buf,
            pad: [0; 3],
            mode: StructMode::Map,
        };
        let a = Address([1u8; 20]);
        let d = LogData([2u8; 64]);
        let lr = LogRef {
            address: &a,
            data: &d,
        };
        assert!(serialize_log_rmp(&lr, &mut ser).is_ok());
        assert_eq!(buf.0, vec![0x82]);
    }

    #[test]
    fn serialize_log_rmp_tuple_mode_delegates_to_array_len() {
        let mut buf = Buffer(Vec::new());
        let mut ser = RmpSerializer {
            wr: &mut buf,
            pad: [0; 3],
            mode: StructMode::Tuple,
        };
        let a = Address([3u8; 20]);
        let d = LogData([4u8; 64]);
        let lr = LogRef {
            address: &a,
            data: &d,
        };
        assert!(serialize_log_rmp(&lr, &mut ser).is_ok());
        assert!(buf.0.is_empty());
    }
}
