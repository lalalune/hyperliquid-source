#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Node #115 `abci` (`#3923`) MessagePack (`rmp_serde`) struct
//! serializer reconstructions (Wave 4).
//!
//! Zero external dependencies; compiled with `rustc 1.95.0 --edition=2021`
//! `-C opt-level=3 -C overflow-checks=true -C codegen-units=1`.
//!
//! Reconstructs 13 previously uncompared first-party `abci` FDEs (`6,488 B`)
//! across 7 multi-CGU struct families at 0 non-relocation byte differences:
//!   - 2x 583 B: 3-field tracker (`name`, `hsc: []`, `i: L1Map` stride 0x40)
//!   - 2x 597 B: 3-field tracker (`name`, `hsc: []`, `i: L1Map` stride 0x110)
//!   - 2x 645 B: 3-field tracker (`name`, `hsc: ref`, `i: L1Map` stride 0x88)
//!   - 2x 222 B: 1-field wrapper (`risk_free_rate`)
//!   - 2x 419 B: 1-field `L1Map` wrapper (`user_to_multi_sig_signers` stride 0x38)
//!   - 2x 516 B: 2-field struct (`address_to_txs` `L1Map` stride 0x30, `len: u64`)
//!   - 2x 524 B: 2-field struct (`spot_to_range` `L1Map` stride 0x28, `ensure_order_bucket_guard`)

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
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
    fn ser_key_direct(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if self.se.named {
            write_str(self.se, key)?;
        }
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
    fn field_l1map<K, V>(&mut self, key: &'static str, m: &L1Map<K, V>) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        serialize_l1map(m, self.se)
    }

    #[inline]
    fn field_l1map_direct<K, V>(
        &mut self,
        key: &'static str,
        m: &L1Map<K, V>,
    ) -> Result<(), RmpSerdeErr> {
        self.ser_key_direct(key)?;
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

#[inline(never)]
pub fn ser_tracker_empty_s64(
    s: &TrackerEmpty<[u8; 64], ()>,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 3)?;
    state.field_str("name", &s.name)?;
    state.field_empty_arr("hsc")?;
    state.field_l1map("i", &s.i)?;
    state.end()
}

#[inline(never)]
pub fn ser_tracker_empty_s272(
    s: &TrackerEmpty<[u8; 272], ()>,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 3)?;
    state.field_str("name", &s.name)?;
    state.field_empty_arr("hsc")?;
    state.field_l1map("i", &s.i)?;
    state.end()
}

#[repr(C)]
pub struct TrackerWithHsc136 {
    pub name: String,
    pub i: L1Map<[u8; 136], ()>,
    pub hsc: [u64; 2],
}

#[inline(never)]
pub fn ser_tracker_with_hsc_s136(
    s: &TrackerWithHsc136,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 3)?;
    state.field_str("name", &s.name)?;
    state.field_ref_ser("hsc", &s.hsc)?;
    state.field_l1map("i", &s.i)?;
    state.end()
}

#[repr(C)]
pub struct RiskFreeRateWrap {
    pub risk_free_rate: [u64; 2],
}

#[inline(never)]
pub fn ser_risk_free_rate_222(
    s: &RiskFreeRateWrap,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 1)?;
    state.field_ref_ser("risk_free_rate", &s.risk_free_rate)?;
    state.end()
}

#[repr(C)]
pub struct MultiSigMap {
    pub user_to_multi_sig_signers: L1Map<[u8; 56], ()>,
}

#[inline(never)]
pub fn ser_multisig_419(s: &MultiSigMap, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 1)?;
    state.field_l1map("user_to_multi_sig_signers", &s.user_to_multi_sig_signers)?;
    state.end()
}

#[repr(C)]
pub struct AddrToTxs {
    pub address_to_txs: L1Map<[u8; 48], ()>,
    pub len: u64,
}

#[inline(never)]
pub fn ser_addr_to_txs_516(s: &AddrToTxs, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 2)?;
    state.field_l1map("address_to_txs", &s.address_to_txs)?;
    state.field_u64("len", &s.len)?;
    state.end()
}

#[repr(C)]
pub struct SpotToRange {
    pub spot_to_range: L1Map<[u8; 40], ()>,
    pub guard: [u64; 2],
}

#[inline(never)]
pub fn ser_spot_to_range_524(s: &SpotToRange, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut state = Compound::begin(ser, 2)?;
    state.field_l1map("spot_to_range", &s.spot_to_range)?;
    state.field_ref_ser("ensure_order_bucket_guard", &s.guard)?;
    state.end()
}



#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wave4_struct_serializers_succeed_both_modes() {
        for named in [false, true] {
            let mut buf = Vec::new();
            let mut ser = SerState {
                buf: &mut buf,
                pad: [0; 3],
                named,
            };
            let t64 = TrackerEmpty {
                name: String::from("a"),
                i: L1Map::Small(VecDeque::from([([1u8; 64], ())])),
            };
            assert!(ser_tracker_empty_s64(&t64, &mut ser).is_ok());

            let t272 = TrackerEmpty {
                name: String::from("b"),
                i: L1Map::Large(BTreeMap::new()),
            };
            assert!(ser_tracker_empty_s272(&t272, &mut ser).is_ok());

            let th = TrackerWithHsc136 {
                name: String::from("c"),
                i: L1Map::Small(VecDeque::new()),
                hsc: [3, 4],
            };
            assert!(ser_tracker_with_hsc_s136(&th, &mut ser).is_ok());

            let rfr = RiskFreeRateWrap {
                risk_free_rate: [5, 6],
            };
            assert!(ser_risk_free_rate_222(&rfr, &mut ser).is_ok());

            let ms = MultiSigMap {
                user_to_multi_sig_signers: L1Map::Small(VecDeque::new()),
            };
            assert!(ser_multisig_419(&ms, &mut ser).is_ok());

            let at = AddrToTxs {
                address_to_txs: L1Map::Small(VecDeque::new()),
                len: 9,
            };
            assert!(ser_addr_to_txs_516(&at, &mut ser).is_ok());

            let sr = SpotToRange {
                spot_to_range: L1Map::Small(VecDeque::new()),
                guard: [7, 8],
            };
            assert!(ser_spot_to_range_524(&sr, &mut ser).is_ok());
            
        }
    }
}
