#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Rust reconstruction of 5 large first-party Node #115 `abci` (#3923)
//! `rmp_serde` `SerializeStruct` serializers (`+5,627 B`):
//!
//! 1. `0x28b7cf0` (`679 B`, 25 relocs): 10-field `Locus` sub-struct (`f07d8`)
//! 2. `0x29a67c0` (`844 B`, 28 relocs): 15-field `abci` state struct (standalone)
//! 3. `0x2a8b860` (`849 B`, 30 relocs): standalone `Locus` (17 fields)
//! 4. `0x5673ff0` (`919 B`, 32 relocs): 15-field `abci` state struct (`serialize_field` wrapper)
//! 5. `0x2c6bee0` (`2,336 B`, 95 relocs): standalone `Exchange` (59 fields, out-of-line `Locus`)

use std::hint::black_box;
use std::io;

#[repr(C)]
pub struct SerState<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 3],
    pub named: bool,
}

pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

pub enum RmpSerdeErr {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
}

pub enum Marker {
    FixPos(u8),
    U8,
    U16,
    U32,
    U64,
}

impl From<ValueWriteError> for RmpSerdeErr {
    #[inline]
    fn from(e: ValueWriteError) -> Self {
        Self::InvalidValueWrite(e)
    }
}

#[inline(never)]
fn write_map_len(ser: &mut SerState<'_>, len: u32) -> Result<Marker, ValueWriteError> {
    black_box((ser, len, 1u8));
    black_box(Ok(Marker::U32))
}

#[inline(never)]
fn write_array_len(ser: &mut SerState<'_>, len: u32) -> Result<Marker, ValueWriteError> {
    black_box((ser, len, 2u8));
    black_box(Ok(Marker::U32))
}

#[inline(never)]
fn write_str(ser: &mut SerState<'_>, s: &str) -> Result<(), ValueWriteError> {
    black_box((ser, s, 3u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ref_ser<T>(field: &T, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((field, ser, 1u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_ref<T>(ser: &mut SerState<'_>, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, field, 2u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_u8(ser: &mut SerState<'_>, v: u8) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 3u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_u64(ser: &mut SerState<'_>, v: u64) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 5u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_bool(ser: &mut SerState<'_>, v: bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 6u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_bool_ref(ser: &mut SerState<'_>, v: &bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, *v, 61u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_unit(ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((ser, 7u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_ser_opt_u64(ser: &mut SerState<'_>, v: Option<u64>) -> Result<(), RmpSerdeErr> {
    black_box((ser, v, 8u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_ref<T>(ser: &mut SerState<'_>, key: &str, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, field, 9u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u32(ser: &mut SerState<'_>, key: &str, v: u32) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 10u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u64(ser: &mut SerState<'_>, key: &str, v: u64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 11u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_bool(ser: &mut SerState<'_>, key: &str, v: bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 12u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_bool_ref(ser: &mut SerState<'_>, key: &str, v: &bool) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, *v, 121u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_f64(ser: &mut SerState<'_>, key: &str, v: f64) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 14u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_opt_u64(ser: &mut SerState<'_>, key: &str, v: Option<u64>) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 13u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u64_f64(ser: &mut SerState<'_>, key: &str, v: (u64, f64)) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 15u8));
    black_box(Ok(()))
}

pub struct Compound<'a, 'b> {
    se: &'a mut SerState<'b>,
}

impl<'a, 'b> Compound<'a, 'b> {
    #[inline]
    fn begin(se: &'a mut SerState<'b>, len: u32) -> Result<Self, RmpSerdeErr> {
        if se.named {
            write_map_len(se, len)?;
        } else {
            write_array_len(se, len)?;
        }
        Ok(Compound { se })
    }

    #[inline]
    fn ser_key(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if !self.se.named {
            return Ok(());
        }
        write_str(self.se, key)?;
        Ok(())
    }

    #[inline]
    fn field_ref_ser<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ref_ser(val, self.se)
    }

    #[inline]
    fn field_ser_ref<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_ref(self.se, val)
    }

    #[inline]
    fn field_key_ref<T>(&mut self, key: &'static str, tag: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_key_ref(self.se, tag, val)
    }

    #[inline]
    fn field_bool_hoist(&mut self, key: &'static str, val: &bool) -> Result<(), RmpSerdeErr> {
        let v = *val;
        self.ser_key(key)?;
        ser_ser_bool(self.se, v)
    }

    #[inline]
    fn end(self) -> Result<(), RmpSerdeErr> {
        Ok(())
    }
}

// =========================================================================
// 1. Sub10 (679 B): 0x28b7cf0
// =========================================================================
#[repr(C)]
pub struct Sub10 {
    pub f000: [u8; 0xb0],
    pub f0b0: [u8; 0x48],
    pub f0f8: [u8; 0x20],
    pub f118: [u8; 0x20],
    pub f138: [u8; 0x20],
    pub f158: [u8; 0x18],
    pub u170: u64,
    pub u178: u64,
    pub u180: u64,
    pub u188: u32,
}

#[inline(never)]
pub fn ser_sub10_679(s: &Sub10, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 0xa)?;
    st.field_ref_ser("123456789012", &s.f000)?;
    st.field_ser_ref("1234567890123456", &s.f158)?;
    st.field_ser_ref("12345678901", &s.f0b0)?;
    st.field_ref_ser("123456789012345", &s.f0f8)?;
    st.field_ref_ser("a234567890123456", &s.f118)?;
    ser_key_u64(st.se, "1234567890123456789012", s.u170)?;
    ser_ser_u64(st.se, s.u178)?;
    ser_key_u64(st.se, "1234567890123456789012345", s.u180)?;
    ser_ser_ref(st.se, &s.f138)?;
    ser_key_u32(st.se, "123456789012345", s.u188)?;
    st.end()
}

// =========================================================================
// 2 & 4. Struct15 (844 B standalone 0x29a67c0, 919 B wrapped 0x5673ff0)
// =========================================================================
#[repr(C)]
pub struct Struct15 {
    pub f0000: [u8; 0x1b40],
    pub f1b40: [u8; 0x378],
    pub o1eb8: Option<u64>,
    pub f1ec8: [u8; 0x3b0],
    pub f2278: [u8; 0x3b0],
    pub f2628: [u8; 0x18],
    pub f2640: [u8; 0x18],
    pub f2658: [u8; 0x20],
    pub f2678: [u8; 0x20],
    pub f2698: [u8; 0x18],
    pub f26b0: [u8; 0x20],
    pub b26d0: bool,
    pub b26d1: bool,
    pub b26d2: bool,
    pub b26d3: bool,
}

#[inline(never)]
pub fn ser_struct15_844(s: &Struct15, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 0xf)?;
    st.field_ref_ser("123456", &s.f0000)?;
    st.field_ref_ser("1234567890123", &s.f1b40)?;
    ser_key_ref(st.se, "1234567890123456789", &s.f1ec8)?;
    ser_key_ref(st.se, "12345678901234567", &s.f2278)?;
    st.field_bool_hoist("12345678901234", &s.b26d0)?;
    ser_ser_ref(st.se, &s.f2628)?;
    ser_ser_ref(st.se, &s.f2640)?;
    ser_key_bool(st.se, "12345678901234567890", s.b26d1)?;
    ser_ser_ref(st.se, &s.f2698)?;
    ser_ser_ref(st.se, &s.f2678)?;
    ser_key_bool(st.se, "ab", s.b26d2)?;
    ser_ser_ref(st.se, &s.f26b0)?;
    ser_ser_ref(st.se, &s.f2658)?;
    ser_ser_opt_u64(st.se, s.o1eb8)?;
    ser_key_bool(st.se, "cd", s.b26d3)?;
    st.end()
}

#[inline(never)]
fn ser_struct15_wrap_919(ser: &mut SerState<'_>, s: &Struct15) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str(ser, "123456789")?;
    }
    let mut st = Compound::begin(ser, 0xf)?;
    st.field_ref_ser("123456", &s.f0000)?;
    st.field_ref_ser("1234567890123", &s.f1b40)?;
    ser_key_ref(st.se, "1234567890123456789", &s.f1ec8)?;
    ser_key_ref(st.se, "12345678901234567", &s.f2278)?;
    st.field_bool_hoist("12345678901234", &s.b26d0)?;
    ser_ser_ref(st.se, &s.f2628)?;
    ser_ser_ref(st.se, &s.f2640)?;
    ser_key_bool(st.se, "12345678901234567890", s.b26d1)?;
    ser_ser_ref(st.se, &s.f2698)?;
    ser_key_ref(st.se, "abc", &s.f2678)?;
    ser_key_bool(st.se, "ab", s.b26d2)?;
    ser_ser_ref(st.se, &s.f26b0)?;
    ser_ser_ref(st.se, &s.f2658)?;
    ser_key_opt_u64(st.se, "def", s.o1eb8)?;
    ser_key_bool(st.se, "cd", s.b26d3)?;
    st.end()
}

// =========================================================================
// 3 & 5. Standalone Locus (849 B, 0x2a8b860) & Exchange (2,336 B, 0x2c6bee0)
// =========================================================================
#[repr(C)]
pub struct ExchangeRaw {
    pub f0000: [u8; 0x80],
    pub f0080: [u8; 0x5f0],
    pub f0670: [u8; 0x150],
    pub f07c0: [u8; 0x18],
    pub f07d8: [u8; 0x190],
    pub f0968: [u8; 0x48],
    pub f09b0: [u8; 0x48],
    pub f09f8: [u8; 0x20],
    pub f0a18: [u8; 0x20],
    pub f0a38: [u8; 0x40],
    pub f0a78: [u8; 0x100],
    pub f0b78: [u8; 0x18],
    pub u0b90: u64,
    pub b0b98: bool,
    pub b0b99: u8,
    pub b0b9a: u8,
    pub _p0: [u8; 5],
    pub f0ba0: [u8; 0x1e8],
    pub f0d88: [u8; 0x360],
    pub o10e8: Option<u64>,
    pub o10f8: Option<u64>,
    pub f1108: [u8; 0x26d8],
    pub p37e0: (u64, f64),
    pub f37f0: [u8; 0x40],
    pub f3830: [u8; 0x28],
    pub f3858: [u8; 0xb0],
    pub f3908: [u8; 0xf8],
    pub f3a00: [u8; 0x40],
    pub f3a40: [u8; 0x40],
    pub f3a80: [u8; 0x40],
    pub f3ac0: [u8; 0x18],
    pub f3ad8: [u8; 0x18],
    pub f3af0: [u8; 0x168],
    pub f3c58: [u8; 0x90],
    pub f3ce8: [u8; 0x58],
    pub f3d40: [u8; 0x38],
    pub f3d78: [u8; 0x20],
    pub f3d98: [u8; 0xb8],
    pub f3e50: [u8; 0xb8],
    pub f3f08: [u8; 0x80],
    pub f3f88: [u8; 0x20],
    pub f3fa8: [u8; 0x20],
    pub f3fc8: [u8; 0x30],
    pub f3ff8: [u8; 0x20],
    pub f4018: [u8; 0x20],
    pub f4038: [u8; 0x20],
    pub f4058: [u8; 0x48],
    pub f40a0: [u8; 0x20],
    pub f40c0: [u8; 0x78],
    pub f4138: [u8; 0x20],
    pub f4158: [u8; 0x10],
    pub f4168: [u8; 0x10],
    pub f4178: [u8; 0x10],
    pub f4188: [u8; 0x10],
    pub f4198: [u8; 0x10],
    pub f41a8: [u8; 0x30],
    pub f41d8: [u8; 0x10],
    pub f41e8: [u8; 0x18],
    pub f4200: [u8; 0x20],
    pub d4220: f64,
    pub u4228: u64,
    pub u4230: u64,
    pub d4238: f64,
    pub f4240: [u8; 0x10],
    pub f4250: [u8; 0x18],
    pub u4268: u64,
    pub u4270: u64,
    pub _p1: [u8; 0x10],
    pub f4288: [u8; 0xc],
    pub f4294: [u8; 0xc],
    pub f42a0: [u8; 0xc],
    pub b42ac: bool,
    pub b42ad: bool,
    pub b42ae: bool,
    pub b42af: bool,
    pub f42b0: [u8; 0x10],
}

#[inline(never)]
pub fn ser_locus_849(s: &ExchangeRaw, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 0x11)?;
    st.field_ref_ser("ctx", &s.f0000)?;
    st.field_key_ref("cls", "12345678901234", &s.f07c0)?;
    st.field_ref_ser("spt", &s.f0080)?;
    st.field_ref_ser("csk", &s.f07d8)?;
    st.field_ser_ref("f16", &s.f0968)?;
    ser_ser_u8(st.se, s.b0b9a)?;
    ser_ser_bool_ref(st.se, &s.b0b98)?;
    ser_ser_ref(st.se, &s.f09f8)?;
    ser_ser_ref(st.se, &s.f0670)?;
    ser_ser_ref(st.se, &s.f0b78)?;
    ser_ser_ref(st.se, &s.f0a78)?;
    ser_ser_ref(st.se, &s.f09b0)?;
    ser_ser_ref(st.se, &s.f0a18)?;
    ser_ser_u8(st.se, s.b0b99)?;
    ser_ser_u64(st.se, s.u0b90)?;
    ser_ser_ref(st.se, &s.f0a38)?;
    ser_ser_unit(st.se)?;
    st.end()
}

#[inline(never)]
pub fn ser_exchange_2336(s: &ExchangeRaw, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 0x3b)?;
    st.field_ref_ser("locus", s)?;
    st.field_key_ref("123456789", "12345678", &s.f3ac0)?;
    st.field_key_ref("1234567890", "12345", &s.f3ad8)?;
    st.field_ref_ser("1234567890123", &s.f3af0)?;
    st.field_ref_ser("123456789012345678901234", &s.f4158)?;
    ser_key_ref(st.se, "12345678901234567890", &s.f4168)?;
    ser_ser_ref(st.se, &s.f3c58)?;
    ser_key_ref(st.se, "1234567890123456789", &s.f41e8)?;
    ser_ser_ref(st.se, &s.f0ba0)?;
    ser_ser_ref(st.se, &s.f3f08)?;
    ser_ser_ref(st.se, &s.f0d88)?;
    ser_ser_ref(st.se, &s.f4200)?;
    ser_key_f64(st.se, "123456789012345678901234567890", s.d4220)?;
    ser_ser_opt_u64(st.se, s.o10e8)?;
    ser_key_ref(st.se, "123456789012345678901234567890123456789012345678901", &s.f4178)?;
    ser_key_ref(st.se, "a2345678901234567890", &s.f4288)?;
    ser_key_ref(st.se, "b2345678901234567890", &s.f4294)?;
    ser_ser_u64(st.se, s.u4228)?;
    ser_ser_ref(st.se, &s.f3ce8)?;
    ser_ser_ref(st.se, &s.f3f88)?;
    ser_key_ref(st.se, "123456789012345678901234567890123456", &s.f4188)?;
    ser_ser_ref(st.se, &s.f3fa8)?;
    ser_ser_ref(st.se, &s.f3fc8)?;
    ser_key_bool_ref(st.se, "1234567890123", &s.b42ac)?;
    ser_key_u64(st.se, "123456789012345", s.u4230)?;
    ser_key_f64(st.se, "123456789012345678901234567890123", s.d4238)?;
    ser_ser_opt_u64(st.se, s.o10f8)?;
    ser_ser_ref(st.se, &s.f4240)?;
    ser_key_ref(st.se, "12345678901234567890123456", &s.f3a00)?;
    ser_key_ref(st.se, "a2345678901234567890123", &s.f3a40)?;
    ser_key_ref(st.se, "1234567890123456789012345678", &s.f3a80)?;
    ser_ser_ref(st.se, &s.f1108)?;
    ser_ser_ref(st.se, &s.f3d40)?;
    ser_key_ref(st.se, "b2345678901234567890123", &s.f4198)?;
    ser_ser_ref(st.se, &s.f3ff8)?;
    ser_ser_ref(st.se, &s.f4018)?;
    ser_ser_ref(st.se, &s.f4038)?;
    ser_key_u64_f64(st.se, "c234567890123456789012345678", s.p37e0)?;
    ser_key_bool(st.se, "12345678901", s.b42ad)?;
    ser_ser_ref(st.se, &s.f4058)?;
    ser_ser_ref(st.se, &s.f40a0)?;
    ser_ser_ref(st.se, &s.f40c0)?;
    ser_ser_ref(st.se, &s.f41a8)?;
    ser_key_ref(st.se, "123456789012345678901234", &s.f41d8)?;
    ser_ser_ref(st.se, &s.f4250)?;
    ser_key_ref(st.se, "k77", &s.f42a0)?;
    ser_key_bool(st.se, "a234567890123", s.b42ae)?;
    ser_key_u64(st.se, "1234567890123456789012345678901", s.u4268)?;
    ser_ser_ref(st.se, &s.f37f0)?;
    ser_ser_ref(st.se, &s.f4138)?;
    ser_key_bool(st.se, "c2345678901234567890123", s.b42af)?;
    ser_ser_ref(st.se, &s.f3830)?;
    ser_ser_ref(st.se, &s.f3d78)?;
    ser_ser_ref(st.se, &s.f3858)?;
    ser_ser_ref(st.se, &s.f42b0)?;
    ser_key_u64(st.se, "k87", s.u4270)?;
    ser_ser_ref(st.se, &s.f3d98)?;
    ser_ser_ref(st.se, &s.f3e50)?;
    ser_ser_ref(st.se, &s.f3908)?;
    st.end()
}

pub fn keep_dynamic_keys(
    ser: &mut SerState<'_>,
    s15: &Struct15,
    ex: &ExchangeRaw,
    k: &str,
    u: u64,
    u32v: u32,
    f: f64,
    b: bool,
    o: Option<u64>,
    p: (u64, f64),
) {
    let _ = black_box(ser_struct15_wrap_919(ser, s15));
    let _ = black_box(ser_key_ref(ser, k, &ex.f07c0));
    let _ = black_box(ser_key_ref(ser, k, &s15.f1ec8));
    let _ = black_box(ser_key_ref(ser, k, &s15.f2678));
    let _ = black_box(ser_key_u32(ser, k, u32v));
    let _ = black_box(ser_key_u64(ser, k, u));
    let _ = black_box(ser_key_f64(ser, k, f));
    let _ = black_box(ser_key_bool(ser, k, b));
    let _ = black_box(ser_key_bool_ref(ser, k, &b));
    let _ = black_box(ser_key_opt_u64(ser, k, o));
    let _ = black_box(ser_key_u64_f64(ser, k, p));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_state(buf: &mut Vec<u8>, named: bool) -> SerState<'_> {
        SerState { buf, pad: [0; 3], named }
    }

    #[test]
    fn test_sub10_and_struct15_serializers() {
        let sub = Sub10 {
            f000: [0; 0xb0],
            f0b0: [0; 0x48],
            f0f8: [0; 0x20],
            f118: [0; 0x20],
            f138: [0; 0x20],
            f158: [0; 0x18],
            u170: 1,
            u178: 2,
            u180: 3,
            u188: 4,
        };
        let mut buf = Vec::new();
        assert!(ser_sub10_679(&sub, &mut mk_state(&mut buf, true)).is_ok());
        assert!(ser_sub10_679(&sub, &mut mk_state(&mut buf, false)).is_ok());

        let s15 = Struct15 {
            f0000: [0; 0x1b40],
            f1b40: [0; 0x378],
            o1eb8: Some(99),
            f1ec8: [0; 0x3b0],
            f2278: [0; 0x3b0],
            f2628: [0; 0x18],
            f2640: [0; 0x18],
            f2658: [0; 0x20],
            f2678: [0; 0x20],
            f2698: [0; 0x18],
            f26b0: [0; 0x20],
            b26d0: true,
            b26d1: false,
            b26d2: true,
            b26d3: false,
        };
        assert!(ser_struct15_844(&s15, &mut mk_state(&mut buf, true)).is_ok());
        assert!(ser_struct15_wrap_919(&mut mk_state(&mut buf, true), &s15).is_ok());
    }
}
