#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room `#![forbid(unsafe_code)]` reconstruction of Node #115 first-party `evm` (`#3918`)
//! `L1ToEvmErc20 { token, system_address, contract, wei, user, send_to_evm_data }` MessagePack
//! (`rmp_serde`) serializers across all 3 CGUs:
//!
//! 1. `erc20_serialize_write` (574 B x 3 = 1,722 B): `0x22ea5f0`, `0x38c1040`, `0x5af7240`.
//! 2. `erc20_serialize_vec` (926 B x 3 = 2,778 B): `0x22ea250`, `0x38c1280`, `0x5af6ea0`.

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

#[repr(C)]
pub struct L1ToEvmErc20 {
    pub wei: [u8; 32],
    pub token: u64,
    pub send_to_evm_data: [u8; 0x58],
    pub system_address: [u8; 20],
    pub contract: [u8; 20],
    pub user: [u8; 20],
}

#[inline(never)]
pub fn write_map_len(ser: &mut ThinWriteSerializer, len: u32) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, len));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidMarkerWrite(std::io::Error::other(
            "m",
        )))
    } else {
        Ok(Marker::FixMap(6))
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
        Ok(Marker::FixArray(6))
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
pub fn write_uint(ser: &mut ThinWriteSerializer, v: u64) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, v));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidDataWrite(std::io::Error::other(
            "u",
        )))
    } else {
        Ok(Marker::FixPos(0))
    }
}

#[inline(never)]
pub fn ser_h160_wr(v: &[u8; 20], s: &mut ThinWriteSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::DepthLimitExceeded)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_u256_wr(v: &[u8; 32], s: &mut ThinWriteSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::UnknownLength)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_send_data_wr(s: &mut ThinWriteSerializer, v: &[u8; 0x58]) -> Result<(), RmpError> {
    std::hint::black_box((s, v));
    if std::hint::black_box(false) {
        Err(RmpError::UnknownLength)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn write_uint_vec(ser: &mut VecSerializer, v: u64) -> Result<Marker, ValueWriteError> {
    std::hint::black_box((ser, v));
    if std::hint::black_box(false) {
        Err(ValueWriteError::InvalidDataWrite(std::io::Error::other(
            "u",
        )))
    } else {
        Ok(Marker::FixPos(0))
    }
}

#[inline(never)]
pub fn write_str_vec_oom(ser: &mut VecSerializer, s: &str) -> Result<(), ValueWriteError> {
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
pub fn ser_h160_vec(v: &[u8; 20], s: &mut VecSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::DepthLimitExceeded)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_u256_vec(v: &[u8; 32], s: &mut VecSerializer) -> Result<(), RmpError> {
    std::hint::black_box((v, s));
    if std::hint::black_box(false) {
        Err(RmpError::UnknownLength)
    } else {
        Ok(())
    }
}

#[inline(never)]
pub fn ser_send_data_vec(s: &mut VecSerializer, v: &[u8; 0x58]) -> Result<(), RmpError> {
    std::hint::black_box((s, v));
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
    if ser.is_named {
        write_str(ser, key)?;
    }
    f(val, ser)
}

#[inline(always)]
fn field_u64_ref_wr(
    ser: &mut ThinWriteSerializer,
    key: &'static str,
    val: &u64,
) -> Result<(), RmpError> {
    if (ser.is_named as u8) == 1 {
        write_str(ser, key)?;
    }
    write_uint(ser, *val)?;
    Ok(())
}

#[inline(never)]
pub fn erc20_serialize_write(
    val: &L1ToEvmErc20,
    ser: &mut ThinWriteSerializer,
) -> Result<(), RmpError> {
    if ser.is_named {
        write_map_len(ser, 6)?;
    } else {
        write_array_len(ser, 6)?;
    }
    field_u64_ref_wr(ser, "token", &val.token)?;
    field_wr(ser, "system_address", &val.system_address, ser_h160_wr)?;
    field_wr(ser, "contract", &val.contract, ser_h160_wr)?;
    field_wr(ser, "wei", &val.wei, ser_u256_wr)?;
    field_wr(ser, "user", &val.user, ser_h160_wr)?;
    ser_send_data_wr(ser, &val.send_to_evm_data)?;
    Ok(())
}

#[inline]
fn write_str_inline(wr: &mut Vec<u8>, s: &str) -> Result<(), RmpError> {
    wr.extend_from_slice(&[0xa0 | (s.len() as u8)]);
    wr.extend_from_slice(s.as_bytes());
    Ok(())
}

#[inline]
fn field_vec_in<T>(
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

#[inline]
fn field_vec_out<T>(
    ser: &mut VecSerializer,
    key: &'static str,
    val: &T,
    f: fn(&T, &mut VecSerializer) -> Result<(), RmpError>,
) -> Result<(), RmpError> {
    if ser.is_named {
        write_str_vec_oom(ser, key)?;
    }
    f(val, ser)
}

#[inline(never)]
pub fn erc20_serialize_vec(val: &L1ToEvmErc20, ser: &mut VecSerializer) -> Result<(), RmpError> {
    if ser.is_named {
        ser.wr.extend_from_slice(&[0x86u8]);
    } else {
        ser.wr.extend_from_slice(&[0x96u8]);
    }
    if (ser.is_named as u8) == 1 {
        write_str_inline(&mut ser.wr, "token")?;
    }
    write_uint_vec(ser, val.token)?;
    field_vec_in(ser, "system_address", &val.system_address, ser_h160_vec)?;
    field_vec_in(ser, "contract", &val.contract, ser_h160_vec)?;
    field_vec_out(ser, "wei", &val.wei, ser_u256_vec)?;
    field_vec_out(ser, "user", &val.user, ser_h160_vec)?;
    ser_send_data_vec(ser, &val.send_to_evm_data)?;
    Ok(())
}

#[inline(never)]
pub fn keep_rawvec_layout_polymorphic(v: &mut Vec<u64>, s: &[u64]) {
    v.extend_from_slice(s);
}

#[used]
pub static K1: fn(&L1ToEvmErc20, &mut ThinWriteSerializer) -> Result<(), RmpError> =
    erc20_serialize_write;
#[used]
pub static K2: fn(&L1ToEvmErc20, &mut VecSerializer) -> Result<(), RmpError> = erc20_serialize_vec;
#[used]
pub static K3: fn(&mut ThinWriteSerializer, u32) -> Result<Marker, ValueWriteError> = write_map_len;
#[used]
pub static K4: fn(&mut ThinWriteSerializer, u32) -> Result<Marker, ValueWriteError> =
    write_array_len;
#[used]
pub static K5: fn(&mut ThinWriteSerializer, &str) -> Result<(), ValueWriteError> = write_str;
#[used]
pub static K6: fn(&mut ThinWriteSerializer, u64) -> Result<Marker, ValueWriteError> = write_uint;
#[used]
pub static K7: fn(&[u8; 20], &mut ThinWriteSerializer) -> Result<(), RmpError> = ser_h160_wr;
#[used]
pub static K8: fn(&[u8; 32], &mut ThinWriteSerializer) -> Result<(), RmpError> = ser_u256_wr;
#[used]
pub static K9: fn(&mut ThinWriteSerializer, &[u8; 0x58]) -> Result<(), RmpError> = ser_send_data_wr;
#[used]
pub static K10: fn(&mut VecSerializer, u64) -> Result<Marker, ValueWriteError> = write_uint_vec;
#[used]
pub static K11: fn(&mut VecSerializer, &str) -> Result<(), ValueWriteError> = write_str_vec_oom;
#[used]
pub static K12: fn(&[u8; 20], &mut VecSerializer) -> Result<(), RmpError> = ser_h160_vec;
#[used]
pub static K13: fn(&[u8; 32], &mut VecSerializer) -> Result<(), RmpError> = ser_u256_vec;
#[used]
pub static K14: fn(&mut VecSerializer, &[u8; 0x58]) -> Result<(), RmpError> = ser_send_data_vec;
#[used]
pub static K15: fn(&mut Vec<u64>, &[u64]) = keep_rawvec_layout_polymorphic;

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_erc20() -> L1ToEvmErc20 {
        L1ToEvmErc20 {
            wei: [0x11; 32],
            token: 42,
            send_to_evm_data: [0; 0x58],
            system_address: [0x22; 20],
            contract: [0x33; 20],
            user: [0x44; 20],
        }
    }

    #[test]
    fn named_vec_serializer_writes_fixmap6_and_inlined_keys() {
        let rec = sample_erc20();
        let mut ser = VecSerializer {
            wr: Vec::new(),
            cfg_a: 0,
            cfg_b: 0,
            cfg_c: 0,
            is_named: true,
        };
        assert!(erc20_serialize_vec(&rec, &mut ser).is_ok());
        assert_eq!(ser.wr, b"\x86\xa5token\xaesystem_address\xa8contract");
    }

    #[test]
    fn compact_vec_serializer_writes_fixarray6_only() {
        let rec = sample_erc20();
        let mut ser = VecSerializer {
            wr: Vec::new(),
            cfg_a: 0,
            cfg_b: 0,
            cfg_c: 0,
            is_named: false,
        };
        assert!(erc20_serialize_vec(&rec, &mut ser).is_ok());
        assert_eq!(ser.wr, b"\x96");
    }

    #[test]
    fn write_serializer_succeeds_in_both_modes() {
        let rec = sample_erc20();
        for is_named in [false, true] {
            let mut ser = ThinWriteSerializer {
                wr: 0,
                cfg_a: 0,
                cfg_b: 0,
                cfg_c: 0,
                is_named,
            };
            assert!(erc20_serialize_write(&rec, &mut ser).is_ok());
        }
    }
}
