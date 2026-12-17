#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room `#![forbid(unsafe_code)]`, zero-external-dep `rustc 1.95.0` reconstruction of
//! Node `#115` first-party `evm` (`#3918`) `DestinationCall` MessagePack (`rmp_serde` Write)
//! serializers across both CGUs (`0x22f2a20`, `0x44dad80` — `501 B × 2 = 1,002 B`, `0` diffs).

use std::num::NonZeroUsize;

pub enum ValueWriteError {
    InvalidMarkerWrite(std::io::Error),
    InvalidDataWrite(std::io::Error),
}

pub enum RmpError {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    InvalidDataModel(&'static str),
    DepthLimitExceeded,
    Syntax(String),
}

impl From<ValueWriteError> for RmpError {
    #[inline(always)]
    fn from(e: ValueWriteError) -> Self {
        RmpError::InvalidValueWrite(e)
    }
}

pub enum Marker {
    FixPos(u8),
    FixMap(u8),
    FixArray(u8),
    FixStr(u8),
    Map16,
    Map32,
    Array16,
    Array32,
}

#[repr(C)]
pub struct ThinWriteSerializer {
    pub wr: u64,
    pub cfg_a: u8,
    pub cfg_b: u8,
    pub cfg_c: u8,
    pub is_named: bool,
}

#[repr(C)]
pub struct Bytes32 {
    pub ptr: NonZeroUsize,
    pub len: usize,
    pub data: usize,
    pub vtable: usize,
}

#[repr(C)]
pub struct B256(pub [u8; 32]);

#[repr(C)]
pub struct DestinationCall {
    pub data: Bytes32,
    pub destination_recipient: B256,
    pub gas_limit: u64,
    pub nonce: u64,
    pub destination_chain_id: u32,
}

#[inline(never)]
pub fn write_map_len(ser: &mut ThinWriteSerializer, len: u32) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, len));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidMarkerWrite(std::io::Error::other("m")))
    } else {
        Ok(Marker::FixMap(5))
    }
}

#[inline(never)]
pub fn write_array_len(ser: &mut ThinWriteSerializer, len: u32) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, len));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidDataWrite(std::io::Error::other("a")))
    } else {
        Ok(Marker::FixArray(5))
    }
}

#[inline(never)]
pub fn write_str(ser: &mut ThinWriteSerializer, s: &str) -> Result<(), ValueWriteError> {
    std::hint::black_box((ser, s));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidDataWrite(std::io::Error::other("s")))
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn write_uint(ser: &mut ThinWriteSerializer, v: u64) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, v));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidDataWrite(std::io::Error::other("u")))
    } else {
        Ok(Marker::FixPos(0))
    }
}

#[inline(never)]
pub fn ser_b256_wr(v: &B256, s: &mut ThinWriteSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::UnknownLength)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_field_bytes_wr(s: &mut ThinWriteSerializer, key: &str, v: &Bytes32) -> Result<(), RmpError> {
    std::hint::black_box((s, key, v));
    if std::hint::black_box(false) {
        Err(RmpError::UnknownLength)
    } else {
        Ok(())
    }
}

#[inline(always)]
fn field_wr<T>(
    ser: &mut ThinWriteSerializer,
    key: &'static str,
    val: &T,
    f: fn(&T, &mut ThinWriteSerializer) -> Result<(), RmpError>,
) -> Result<(), RmpError> {
    if (ser.is_named as u8) == 1 {
        write_str(ser, key)?;
    }
    f(val, ser)
}

#[inline(always)]
fn field_u32_wr(ser: &mut ThinWriteSerializer, key: &'static str, val: &u32) -> Result<(), RmpError> {
    if (ser.is_named as u8) == 1 {
        write_str(ser, key)?;
    }
    write_uint(ser, *val as u64)?;
    Ok(())
}

#[inline(always)]
fn field_u64_val_wr(ser: &mut ThinWriteSerializer, key: &'static str, val: u64) -> Result<(), RmpError> {
    if (ser.is_named as u8) == 1 {
        write_str(ser, key)?;
    }
    write_uint(ser, val)?;
    Ok(())
}

#[inline(always)]
fn field_u64_ref_wr(ser: &mut ThinWriteSerializer, key: &'static str, val: &u64) -> Result<(), RmpError> {
    if (ser.is_named as u8) == 1 {
        write_str(ser, key)?;
    }
    write_uint(ser, *val)?;
    Ok(())
}

#[inline(never)]
pub fn destination_call_serialize_write(
    val: &DestinationCall,
    ser: &mut ThinWriteSerializer,
) -> Result<(), RmpError> {
    if ser.is_named {
        write_map_len(ser, 5)?;
    } else {
        write_array_len(ser, 5)?;
    }
    field_wr(ser, "destination_recipient", &val.destination_recipient, ser_b256_wr)?;
    field_u32_wr(ser, "destination_chain_id", &val.destination_chain_id)?;
    field_u64_val_wr(ser, "gas_limit", val.gas_limit)?;
    field_u64_ref_wr(ser, "nonce", &val.nonce)?;
    ser_field_bytes_wr(ser, "data", &val.data)?;
    Ok(())
}

#[used]
pub static K1: fn(&DestinationCall, &mut ThinWriteSerializer) -> Result<(), RmpError> =
    destination_call_serialize_write;
#[used]
pub static K2: fn(&mut ThinWriteSerializer, u32) -> Result<Marker, ValueWriteError> = write_map_len;
#[used]
pub static K3: fn(&mut ThinWriteSerializer, u32) -> Result<Marker, ValueWriteError> = write_array_len;
#[used]
pub static K4: fn(&mut ThinWriteSerializer, &str) -> Result<(), ValueWriteError> = write_str;
#[used]
pub static K5: fn(&mut ThinWriteSerializer, u64) -> Result<Marker, ValueWriteError> = write_uint;
#[used]
pub static K6: fn(&B256, &mut ThinWriteSerializer) -> Result<(), RmpError> = ser_b256_wr;
#[used]
pub static K7: fn(&mut ThinWriteSerializer, &str, &Bytes32) -> Result<(), RmpError> = ser_field_bytes_wr;

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_call() -> DestinationCall {
        DestinationCall {
            data: Bytes32 {
                ptr: NonZeroUsize::new(1).expect("non-zero"),
                len: 0,
                data: 0,
                vtable: 0,
            },
            destination_recipient: B256([0xAB; 32]),
            gas_limit: 210_000,
            nonce: 7,
            destination_chain_id: 999,
        }
    }

    #[test]
    fn struct_layout_matches_node115_offsets() {
        let c = sample_call();
        let base = &c as *const DestinationCall as usize;
        assert_eq!((&c.data as *const Bytes32 as usize) - base, 0x00);
        assert_eq!((&c.destination_recipient as *const B256 as usize) - base, 0x20);
        assert_eq!((&c.gas_limit as *const u64 as usize) - base, 0x40);
        assert_eq!((&c.nonce as *const u64 as usize) - base, 0x48);
        assert_eq!((&c.destination_chain_id as *const u32 as usize) - base, 0x50);
    }

    #[test]
    fn serialize_write_succeeds_named_and_compact() {
        let c = sample_call();
        for is_named in [false, true] {
            let mut ser = ThinWriteSerializer {
                wr: 0,
                cfg_a: 0,
                cfg_b: 0,
                cfg_c: 0,
                is_named,
            };
            assert!(destination_call_serialize_write(&c, &mut ser).is_ok());
        }
    }
}
