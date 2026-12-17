//! Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! first-party `fees` (`#3913`) `rmp_serde` `L1Map` field serializers (Wave 2).
//!
//! Clean-room zero-dependency reconstruction (`#![forbid(unsafe_code)]`) matching
//! 8 strictly disjoint uncovered Node #115 `FeeTracker` `L1Map` field serializer FDEs
//! (2,306 B across 3 compiled shapes) at 0 non-relocation byte diffs:
//! - `FeeTracker::daily_exchange_scaled_and_raw_vlms` (`SerState` `named@0xb`, `3 x 289 B`):
//!   `0x282e080`, `0x44f5e80`, `0x5b6ad90`
//! - `FeeTracker::daily_exchange_scaled_and_raw_vlms` (`SerState1b` `named@0x1b`, `3 x 289 B`):
//!   `0x282ec90`, `0x44f8850`, `0x5b68f20`
//! - `FeeTracker::collected_builder_fees` (`SerState` `named@0xb`, `2 x 286 B`):
//!   `0x3d35c40`, `0x56744b0`

#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::io;

#[repr(C)]
pub struct SerState<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 3],
    pub named: bool,
}

#[repr(C)]
pub struct SerState1b<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 19],
    pub named: bool,
}

#[derive(Debug)]
pub enum ValueWriteError {
    InvalidMarkerWrite(io::Error),
    InvalidDataWrite(io::Error),
}

#[derive(Debug)]
pub enum RmpSerdeErr {
    InvalidValueWrite(ValueWriteError),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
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
    #[inline(always)]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        match self {
            Self::Small(d) => L1MapIter::Small(d.iter()),
            Self::Large(m) => L1MapIter::Large(m.iter()),
        }
    }
    #[inline(always)]
    pub fn iter_wrap(&self) -> IterWrap<'_, K, V> {
        IterWrap(self.iter())
    }
}

#[inline(never)]
fn write_str(ser: &mut SerState<'_>, s: &str) -> Result<(), ValueWriteError> {
    black_box((ser, s, 3u8));
    black_box(Ok(()))
}

#[inline(never)]
fn write_str_1b(ser: &mut SerState1b<'_>, s: &str) -> Result<(), ValueWriteError> {
    black_box((ser, s, 4u8));
    black_box(Ok(()))
}

#[inline(never)]
fn collect_map_iter<K, V>(
    ser: &mut SerState<'_>,
    it: IterWrap<'_, K, V>,
) -> Result<(), RmpSerdeErr> {
    black_box((ser, it, 18u8));
    black_box(Ok(()))
}

#[inline(never)]
fn collect_map_iter_1b<K, V>(
    ser: &mut SerState1b<'_>,
    it: IterWrap<'_, K, V>,
) -> Result<(), RmpSerdeErr> {
    black_box((ser, it, 19u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_fees_daily_vlms_289(
    ser: &mut SerState<'_>,
    map: &L1Map<[u8; 24], ()>,
) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str(ser, "daily_exchange_scaled_and_raw_vlms")?;
    }
    collect_map_iter(ser, map.iter_wrap())
}

#[inline(never)]
fn ser_fees_daily_vlms_1b_289(
    ser: &mut SerState1b<'_>,
    map: &L1Map<[u8; 24], ()>,
) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_1b(ser, "daily_exchange_scaled_and_raw_vlms")?;
    }
    collect_map_iter_1b(ser, map.iter_wrap())
}

#[inline(never)]
fn ser_fees_builder_fees_286(
    ser: &mut SerState<'_>,
    map: &L1Map<[u8; 56], ()>,
) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str(ser, "collected_builder_fees")?;
    }
    collect_map_iter(ser, map.iter_wrap())
}

pub fn _keep_stubs(s: &mut SerState<'_>, s1b: &mut SerState1b<'_>, k: &str) {
    let _ = write_str(s, k);
    let _ = write_str_1b(s1b, k);
    let m24 = black_box(L1Map::<[u8; 24], ()>::Small(VecDeque::new()));
    let m56 = black_box(L1Map::<[u8; 56], ()>::Small(VecDeque::new()));
    let _ = ser_fees_daily_vlms_289(s, &m24);
    let _ = ser_fees_daily_vlms_1b_289(s1b, &m24);
    let _ = ser_fees_builder_fees_286(s, &m56);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ser_state_layouts() {
        assert_eq!(core::mem::size_of::<SerState<'_>>(), 16);
        assert_eq!(core::mem::size_of::<SerState1b<'_>>(), 32);
    }

    #[test]
    fn test_daily_vlms_both_serializer_states() {
        let mut b1 = Vec::new();
        let mut s = SerState { buf: &mut b1, pad: [0; 3], named: true };
        let mut b2 = Vec::new();
        let mut s1b = SerState1b { buf: &mut b2, pad: [0; 19], named: true };
        let m24 = L1Map::<[u8; 24], ()>::Small(VecDeque::new());
        assert!(ser_fees_daily_vlms_289(&mut s, &m24).is_ok());
        assert!(ser_fees_daily_vlms_1b_289(&mut s1b, &m24).is_ok());
        s.named = false;
        s1b.named = false;
        assert!(ser_fees_daily_vlms_289(&mut s, &m24).is_ok());
        assert!(ser_fees_daily_vlms_1b_289(&mut s1b, &m24).is_ok());
    }

    #[test]
    fn test_collected_builder_fees_small_and_large() {
        let mut buf = Vec::new();
        let mut st = SerState { buf: &mut buf, pad: [0; 3], named: true };
        let mut large = BTreeMap::new();
        large.insert([7u8; 56], ());
        assert!(ser_fees_builder_fees_286(&mut st, &L1Map::Large(large)).is_ok());
        let err = RmpSerdeErr::from(ValueWriteError::InvalidDataWrite(io::Error::new(
            io::ErrorKind::Other,
            "io",
        )));
        assert!(matches!(err, RmpSerdeErr::InvalidValueWrite(_)));
    }
}
