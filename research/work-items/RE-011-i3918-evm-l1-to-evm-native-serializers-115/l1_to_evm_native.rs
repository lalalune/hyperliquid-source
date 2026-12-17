#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room `#![forbid(unsafe_code)]` reconstruction of Node #115 first-party `evm` (`#3918`)
//! `L1ToEvmNative { wei: U256, user: H160 }` MessagePack (`rmp_serde`) serializers:
//!
//! 1. `l1_to_evm_native_serialize_vec` (474 B): inline `Vec<u8>` writer across 3 CGU copies
//!    (`0x22eae20`, `0x38c1980`, `0x5af76d0`).
//! 2. `l1_to_evm_native_serialize_write` (301 B): generic `Write` serializer across 3 CGU copies
//!    (`0x22eacf0`, `0x38c1e50`, `0x5af78b0`).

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
pub struct L1ToEvmNative {
    pub wei: [u8; 32],
    pub user: [u8; 20],
}

#[repr(C)]
pub struct VecSerializer {
    pub wr: Vec<u8>,
    pub cfg_a: u8,
    pub cfg_b: u8,
    pub cfg_c: u8,
    pub is_named: bool,
}

#[repr(C)]
pub struct ThinWriteSerializer {
    pub wr: u64,
    pub cfg_a: u8,
    pub cfg_b: u8,
    pub cfg_c: u8,
    pub is_named: bool,
}

#[inline(never)]
pub fn ser_wei_vec(v: &[u8; 32], s: &mut VecSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::UnknownLength)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_user_vec(v: &[u8; 20], s: &mut VecSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::DepthLimitExceeded)
    } else {
        Ok(())
    }
}

#[inline]
fn write_str_inline(wr: &mut Vec<u8>, s: &str) -> Result<(), RmpError> {
    wr.extend_from_slice(&[0xa0 | (s.len() as u8)]);
    wr.extend_from_slice(s.as_bytes());
    Ok(())
}

#[inline]
fn serialize_field_vec<T>(
    ser: &mut VecSerializer,
    key: &'static str,
    val: &T,
    f: fn(&T, &mut VecSerializer) -> Result<(), RmpError>,
) -> Result<(), RmpError> {
    if ser.is_named {
        write_str_inline(&mut ser.wr, key)?;
    }
    f(val, ser)
}

#[inline(never)]
pub fn l1_to_evm_native_serialize_vec(
    val: &L1ToEvmNative,
    ser: &mut VecSerializer,
) -> Result<(), RmpError> {
    if ser.is_named {
        ser.wr.extend_from_slice(&[0x82u8]);
    } else {
        ser.wr.extend_from_slice(&[0x92u8]);
    }
    serialize_field_vec(ser, "wei", &val.wei, ser_wei_vec)?;
    serialize_field_vec(ser, "user", &val.user, ser_user_vec)?;
    Ok(())
}

#[inline(never)]
pub fn write_map_len(ser: &mut ThinWriteSerializer, len: u32) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, len));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidMarkerWrite(std::io::Error::other(
            "m",
        )))
    } else {
        Ok(Marker::FixMap(2))
    }
}

#[inline(never)]
pub fn write_array_len(ser: &mut ThinWriteSerializer, len: u32) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, len));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidDataWrite(std::io::Error::other(
            "a",
        )))
    } else {
        Ok(Marker::FixArray(2))
    }
}

#[inline(never)]
pub fn write_str(ser: &mut ThinWriteSerializer, s: &str) -> Result<(), ValueWriteError> {
    std::hint::black_box((ser, s));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidDataWrite(std::io::Error::other(
            "s",
        )))
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_wei_wr(v: &[u8; 32], s: &mut ThinWriteSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::UnknownLength)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_user_wr(v: &[u8; 20], s: &mut ThinWriteSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::DepthLimitExceeded)
    } else {
        Ok(())
    }
}

#[inline(always)]
fn serialize_field_wr<T>(
    ser: &mut ThinWriteSerializer,
    key: &'static str,
    val: &T,
    f: fn(&T, &mut ThinWriteSerializer) -> Result<(), RmpError>,
) -> Result<(), RmpError> {
    if ser.is_named {
        write_str(ser, key)?;
    }
    f(val, ser)
}

#[inline(never)]
pub fn l1_to_evm_native_serialize_write(
    val: &L1ToEvmNative,
    ser: &mut ThinWriteSerializer,
) -> Result<(), RmpError> {
    if ser.is_named {
        write_map_len(ser, 2)?;
    } else {
        write_array_len(ser, 2)?;
    }
    serialize_field_wr(ser, "wei", &val.wei, ser_wei_wr)?;
    serialize_field_wr(ser, "user", &val.user, ser_user_wr)?;
    Ok(())
}

#[inline(never)]
pub fn keep_rawvec_layout_polymorphic(v: &mut Vec<u64>, s: &[u64]) {
    v.extend_from_slice(s);
}

#[used]
pub static K1: fn(&L1ToEvmNative, &mut VecSerializer) -> Result<(), RmpError> =
    l1_to_evm_native_serialize_vec;
#[used]
pub static K2: fn(&L1ToEvmNative, &mut ThinWriteSerializer) -> Result<(), RmpError> =
    l1_to_evm_native_serialize_write;
#[used]
pub static K3: fn(&mut ThinWriteSerializer, u32) -> Result<Marker, ValueWriteError> = write_map_len;
#[used]
pub static K4: fn(&mut ThinWriteSerializer, u32) -> Result<Marker, ValueWriteError> =
    write_array_len;
#[used]
pub static K5: fn(&mut ThinWriteSerializer, &str) -> Result<(), ValueWriteError> = write_str;
#[used]
pub static K6: fn(&[u8; 32], &mut VecSerializer) -> Result<(), RmpError> = ser_wei_vec;
#[used]
pub static K7: fn(&[u8; 20], &mut VecSerializer) -> Result<(), RmpError> = ser_user_vec;
#[used]
pub static K8: fn(&[u8; 32], &mut ThinWriteSerializer) -> Result<(), RmpError> = ser_wei_wr;
#[used]
pub static K9: fn(&[u8; 20], &mut ThinWriteSerializer) -> Result<(), RmpError> = ser_user_wr;
#[used]
pub static K10: fn(&mut Vec<u64>, &[u64]) = keep_rawvec_layout_polymorphic;

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_vec_serializer_writes_fixmap2_and_wei_user_keys() {
        let rec = L1ToEvmNative {
            wei: [0x11; 32],
            user: [0x22; 20],
        };
        let mut ser = VecSerializer {
            wr: Vec::new(),
            cfg_a: 0,
            cfg_b: 0,
            cfg_c: 0,
            is_named: true,
        };
        assert!(l1_to_evm_native_serialize_vec(&rec, &mut ser).is_ok());
        assert_eq!(ser.wr, b"\x82\xa3wei\xa4user");
    }

    #[test]
    fn compact_vec_serializer_writes_fixarray2_without_keys() {
        let rec = L1ToEvmNative {
            wei: [0; 32],
            user: [0; 20],
        };
        let mut ser = VecSerializer {
            wr: Vec::new(),
            cfg_a: 0,
            cfg_b: 0,
            cfg_c: 0,
            is_named: false,
        };
        assert!(l1_to_evm_native_serialize_vec(&rec, &mut ser).is_ok());
        assert_eq!(ser.wr, b"\x92");
    }

    #[test]
    fn write_serializer_succeeds_in_named_and_compact_modes() {
        let rec = L1ToEvmNative {
            wei: [1; 32],
            user: [2; 20],
        };
        for is_named in [false, true] {
            let mut ser = ThinWriteSerializer {
                wr: 0,
                cfg_a: 0,
                cfg_b: 0,
                cfg_c: 0,
                is_named,
            };
            assert!(l1_to_evm_native_serialize_write(&rec, &mut ser).is_ok());
        }
    }
}
