#![forbid(unsafe_code)]
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

pub struct MayUnwind;
impl Drop for MayUnwind {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unwind");
        }
    }
}

pub struct P0 { pub a: BTreeMap<u64, Vec<u8>>, pub b: BTreeMap<String, Vec<u64>>, pub c: BTreeSet<String>, pub u: MayUnwind, pub pad: [u64; 29], pub al: u128 }
pub struct P1 { pub a: BTreeMap<u32, String>, pub b: BTreeMap<Vec<u8>, u64>, pub c: BTreeSet<Vec<u8>>, pub u: MayUnwind, pub pad: [u64; 29], pub al: u128 }
pub struct P2 { pub a: BTreeMap<u16, Vec<u32>>, pub b: BTreeMap<u64, BTreeMap<u8, u8>>, pub c: Vec<String>, pub u: MayUnwind, pub pad: [u64; 29], pub al: u128 }
pub struct P3 { pub a: BTreeMap<i64, Vec<u16>>, pub b: BTreeMap<String, String>, pub c: Vec<Vec<u8>>, pub u: MayUnwind, pub pad: [u64; 29], pub al: u128 }
pub struct P4 { pub a: BTreeMap<i32, Vec<i64>>, pub b: BTreeMap<u128, String>, pub c: Vec<Vec<u64>>, pub u: MayUnwind, pub pad: [u64; 29], pub al: u128 }

pub enum TxEnv336 {
    V0(P0),
    V1(P1),
    V2(P2),
    V3(P3),
    V4(P4),
}

impl<'de> Deserialize<'de> for TxEnv336 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = TxEnv336;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("t")
            }
        }
        d.deserialize_struct("TxEnv336", &[], V)
    }
}

pub type Pair352 = (u128, TxEnv336);

#[inline(never)]
pub fn force_grow_352(v: &mut Vec<Pair352>, e: Pair352) {
    v.push(black_box(e));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair352_layout_and_niche() {
        assert_eq!(std::mem::size_of::<TxEnv336>(), 336);
        assert_eq!(std::mem::align_of::<TxEnv336>(), 16);
        assert_eq!(std::mem::size_of::<Pair352>(), 0x160);
        assert_eq!(std::mem::align_of::<Pair352>(), 16);
        // 5-variant enum leaves niche tag 5 for Option<Pair352> (no size increase).
        assert_eq!(std::mem::size_of::<Option<Pair352>>(), 0x160);
        assert!(rmp_serde::from_slice::<Vec<Pair352>>(&[0xc4, 0x01, 0x00]).is_err());
    }
}
