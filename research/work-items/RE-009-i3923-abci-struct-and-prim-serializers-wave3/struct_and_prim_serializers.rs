#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Node #115 `abci` (`#3923`) MessagePack (`rmp_serde`) struct and
//! primitive `u64` field serializer reconstructions (Wave 3).
//!
//! Zero external dependencies; compiled with `rustc 1.95.0 --edition=2021`
//! `-C opt-level=3 -C overflow-checks=true`.
//!
//! Reconstructs 27 previously uncompared first-party `abci` FDEs (`11,035 B`)
//! across 6 exact families:
//!   - 4x 585 B: 3-field tracker struct (`name`, `hsc: []`, `i: L1Map` stride 0x68)
//!   - 4x 600 B: 3-field tracker struct (`name`, `hsc: []`, `i: L1Map` stride 0x30)
//!   - 4x 636 B: 3-field tracker struct (`name`, `hsc: ref`, `i: L1Map` stride 0x50)
//!   - 4x 546 B: 6-field quorum wrapper (`tracker`, `qrs`, `highest_quorum_height`, `htm`, `adu`, trailing field)
//!   - 9x 145 B: primitive `u64` field serializers (`pmv`, `pma`, `pmu`, `aci` x2, `system_nonce` x2, `total_fees_collected`, `post_only_until_height`)
//!   - 2x 131 B: constant-0 `u64` field serializers (`aux` x2)

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::io;

#[repr(C)]
pub struct SerState<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 3],
    pub named: bool,
}

/// Mirrors `rmp::encode::ValueWriteError` (two variants carrying `std::io::Error`).
pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

/// Mirrors `rmp_serde::encode::Error` (five variants -> `Result<(), Self>` niche `0x8000_0000_0000_0004`).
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

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum L1MapIter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

pub struct IterWrap<'a, K, V>(pub L1MapIter<'a, K, V>);

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self {
            Self::Small(d) => L1MapIter::Small(d.iter()),
            Self::Large(m) => L1MapIter::Large(m.iter()),
        }
    }

    #[inline]
    pub fn iter_wrap(&self) -> IterWrap<'_, K, V> {
        IterWrap(self.iter())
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
fn write_uint(ser: &mut SerState<'_>, v: u64) -> Result<Marker, ValueWriteError> {
    black_box((ser, v, 4u8));
    black_box(Ok(Marker::U64))
}

#[inline(never)]
fn write_f64(ser: &mut SerState<'_>, v: f64) -> Result<(), ValueWriteError> {
    black_box((ser, v, 5u8));
    black_box(Ok(()))
}

#[inline(never)]
fn collect_map_iter<K, V>(
    ser: &mut SerState<'_>,
    it: IterWrap<'_, K, V>,
) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map<K, V>(m: &L1Map<K, V>, se: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_iter(se, m.iter_wrap())
}

#[inline(never)]
fn ser_field_ref_ser<T>(field: &T, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    black_box((field, ser, 6u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_field_ser_ref<T>(ser: &mut SerState<'_>, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, field, 7u8));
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
    fn field_str(&mut self, key: &'static str, val: &String) -> Result<(), RmpSerdeErr> {
        let s: &str = val.as_str();
        self.ser_key(key)?;
        write_str(self.se, s)?;
        Ok(())
    }

    #[inline]
    fn field_empty_arr(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        write_array_len(self.se, 0)?;
        Ok(())
    }

    #[inline]
    fn field_u64(&mut self, key: &'static str, val: &u64) -> Result<(), RmpSerdeErr> {
        let v = *val;
        self.ser_key(key)?;
        write_uint(self.se, v)?;
        Ok(())
    }

    #[inline]
    fn field_ref_ser<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_field_ref_ser(val, self.se)
    }

    #[inline]
    fn field_ser_ref<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_field_ser_ref(self.se, val)
    }

    #[inline]
    fn field_l1map<K, V>(&mut self, key: &'static str, m: &L1Map<K, V>) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        serialize_l1map(m, self.se)
    }

    #[inline]
    fn end(self) -> Result<(), RmpSerdeErr> {
        Ok(())
    }
}

#[repr(C)]
pub struct TrackerEmpty<K, V> {
    pub name: String,
    pub i: L1Map<K, V>,
}

/// 585 B x 4: 3-field tracker (`name`, `hsc: []`, `i: L1Map` stride 0x68 = 104 B).
#[inline(never)]
pub fn ser_tracker_empty_s104(
    s: &TrackerEmpty<[u8; 104], ()>,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 3)?;
    state.field_str("name", &s.name)?;
    state.field_empty_arr("hsc")?;
    state.field_l1map("i", &s.i)?;
    state.end()
}

/// 600 B x 4: 3-field tracker (`name`, `hsc: []`, `i: L1Map` stride 0x30 = 48 B).
#[inline(never)]
pub fn ser_tracker_empty_s48(
    s: &TrackerEmpty<[u8; 48], ()>,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 3)?;
    state.field_str("name", &s.name)?;
    state.field_empty_arr("hsc")?;
    state.field_l1map("i", &s.i)?;
    state.end()
}

#[repr(C)]
pub struct TrackerWithHsc {
    pub name: String,
    pub i: L1Map<[u8; 80], ()>,
    pub hsc: [u64; 2],
}

/// 636 B x 4: 3-field tracker (`name`, `hsc: ref`, `i: L1Map` stride 0x50 = 80 B).
#[inline(never)]
pub fn ser_tracker_with_hsc_s80(
    s: &TrackerWithHsc,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 3)?;
    state.field_str("name", &s.name)?;
    state.field_ref_ser("hsc", &s.hsc)?;
    state.field_l1map("i", &s.i)?;
    state.end()
}

#[repr(C)]
pub struct QuorumWrap {
    pub tracker: [u64; 9],
    pub qrs: [u64; 3],
    pub htm: [u64; 4],
    pub highest_quorum_height: u64,
    pub adu: f64,
    pub trailing: [u64; 2],
}

/// 546 B x 4: 6-field quorum wrapper (`tracker`, `qrs`, `highest_quorum_height`, `htm`, `adu`, trailing).
#[inline(never)]
pub fn ser_quorum_wrap_546(
    s: &QuorumWrap,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 6)?;
    state.field_ref_ser("tracker", &s.tracker)?;
    state.field_ser_ref("qrs", &s.qrs)?;
    state.field_u64("highest_quorum_height", &s.highest_quorum_height)?;
    state.field_ref_ser("htm", &s.htm)?;
    state.ser_key("adu")?;
    write_f64(state.se, s.adu)?;
    ser_field_ser_ref(state.se, &s.trailing)?;
    state.end()
}

#[inline]
fn ser_uint_err(ser: &mut SerState<'_>, v: u64) -> Result<(), RmpSerdeErr> {
    match write_uint(ser, v) {
        Ok(_) => Ok(()),
        Err(e) => Err(RmpSerdeErr::InvalidValueWrite(e)),
    }
}

/// 145 B x 5: primitive `u64` field serializer with 3-byte key (`pmv`, `pma`, `pmu`, `aci` x2).
#[inline(never)]
fn ser_prim_u64_len3(ser: &mut SerState<'_>, val: u64) -> Result<(), RmpSerdeErr> {
    if ser.named {
        if let Err(e) = write_str(ser, "pmv") {
            return Err(RmpSerdeErr::InvalidValueWrite(e));
        }
    }
    ser_uint_err(ser, val)
}

/// 145 B x 2: primitive `u64` field serializer with 12-byte key (`system_nonce` x2).
#[inline(never)]
fn ser_prim_u64_len12(ser: &mut SerState<'_>, val: u64) -> Result<(), RmpSerdeErr> {
    if ser.named {
        if let Err(e) = write_str(ser, "system_nonce") {
            return Err(RmpSerdeErr::InvalidValueWrite(e));
        }
    }
    ser_uint_err(ser, val)
}

/// 145 B x 1: primitive `u64` field serializer with 20-byte key (`total_fees_collected`).
#[inline(never)]
fn ser_prim_u64_len20(ser: &mut SerState<'_>, val: u64) -> Result<(), RmpSerdeErr> {
    if ser.named {
        if let Err(e) = write_str(ser, "total_fees_collected") {
            return Err(RmpSerdeErr::InvalidValueWrite(e));
        }
    }
    ser_uint_err(ser, val)
}

/// 145 B x 1: primitive `u64` field serializer with 22-byte key (`post_only_until_height`).
#[inline(never)]
fn ser_prim_u64_len22(ser: &mut SerState<'_>, val: u64) -> Result<(), RmpSerdeErr> {
    if ser.named {
        if let Err(e) = write_str(ser, "post_only_until_height") {
            return Err(RmpSerdeErr::InvalidValueWrite(e));
        }
    }
    ser_uint_err(ser, val)
}

/// 131 B x 2: constant-0 `u64` field serializer with 3-byte key (`aux` x2).
#[inline(never)]
fn ser_const0_u64_len3(ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        if let Err(e) = write_str(ser, "aux") {
            return Err(RmpSerdeErr::InvalidValueWrite(e));
        }
    }
    ser_uint_err(ser, 0)
}

/// Keeps internal non-`pub` ABI helpers live without adding C `sret` `mov rax, rbx`.
pub fn drive_internal_prim_serializers(ser: &mut SerState<'_>, v: u64) {
    let _ = black_box(ser_prim_u64_len3(ser, v));
    let _ = black_box(ser_prim_u64_len12(ser, v));
    let _ = black_box(ser_prim_u64_len20(ser, v));
    let _ = black_box(ser_prim_u64_len22(ser, v));
    let _ = black_box(ser_const0_u64_len3(ser));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_and_quorum_serializers_succeed_both_modes() {
        for named in [false, true] {
            let mut buf = Vec::new();
            let mut ser = SerState {
                buf: &mut buf,
                pad: [0; 3],
                named,
            };

            let t104 = TrackerEmpty {
                name: String::from("vote"),
                i: L1Map::Small(VecDeque::from([([7u8; 104], ())])),
            };
            assert!(ser_tracker_empty_s104(&t104, &mut ser).is_ok());

            let mut large48 = BTreeMap::new();
            large48.insert([3u8; 48], ());
            let t48 = TrackerEmpty {
                name: String::from("quorum"),
                i: L1Map::Large(large48),
            };
            assert!(ser_tracker_empty_s48(&t48, &mut ser).is_ok());

            let th = TrackerWithHsc {
                name: String::from("hsc"),
                i: L1Map::Small(VecDeque::new()),
                hsc: [1, 2],
            };
            assert!(ser_tracker_with_hsc_s80(&th, &mut ser).is_ok());

            let qw = QuorumWrap {
                tracker: [0; 9],
                qrs: [0; 3],
                htm: [0; 4],
                highest_quorum_height: 42,
                adu: 0.5,
                trailing: [0; 2],
            };
            assert!(ser_quorum_wrap_546(&qw, &mut ser).is_ok());
            drive_internal_prim_serializers(&mut ser, 12345);
        }
    }

    #[test]
    fn l1map_iter_handles_small_and_large_variants() {
        let small: L1Map<u64, u64> = L1Map::Small(VecDeque::from([(1, 10), (2, 20)]));
        match small.iter_wrap().0 {
            L1MapIter::Small(mut it) => {
                assert_eq!(it.next(), Some(&(1, 10)));
                assert_eq!(it.next(), Some(&(2, 20)));
                assert_eq!(it.next(), None);
            }
            L1MapIter::Large(_) => panic!("expected Small variant"),
        }

        let mut tree = BTreeMap::new();
        tree.insert(9u64, 90u64);
        let large = L1Map::Large(tree);
        match large.iter_wrap().0 {
            L1MapIter::Large(mut it) => {
                assert_eq!(it.next(), Some((&9, &90)));
                assert_eq!(it.next(), None);
            }
            L1MapIter::Small(_) => panic!("expected Large variant"),
        }
    }
}
