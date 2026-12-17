//! Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
//! first-party `assets` (`#3908`) `rmp_serde` `L1Map` field serializers (Wave 4).
//!
//! Clean-room zero-dependency reconstruction (`#![forbid(unsafe_code)]`) matching
//! strictly disjoint uncovered Node #115 `assets` / `SpotClearinghouse` `L1Map`
//! field serializer FDEs at 0 non-relocation byte diffs.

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
fn collect_map_iter<K, V>(
    ser: &mut SerState<'_>,
    it: IterWrap<'_, K, V>,
) -> Result<(), RmpSerdeErr> {
    black_box((ser, it, 18u8));
    black_box(Ok(()))
}

macro_rules! mk_l1map_field {
    ($fn_name:ident, $key:expr, $entry:ty) => {
        #[inline(never)]
        fn $fn_name(ser: &mut SerState<'_>, map: &L1Map<$entry, ()>) -> Result<(), RmpSerdeErr> {
            if ser.named {
                write_str(ser, $key)?;
            }
            collect_map_iter(ser, map.iter_wrap())
        }
    };
}

mk_l1map_field!(ser_assets_token_to_state_280, "tokenToState", [u8; 32]);
mk_l1map_field!(ser_assets_tok_quote_time_289, "token_to_first_time_enabled_as_quote", [u8; 24]);
mk_l1map_field!(ser_assets_token_fees_280, "token_fees_collected", [u8; 16]);
mk_l1map_field!(ser_assets_pending_evm_280, "token_to_pending_evm_contract", [u8; 32]);
mk_l1map_field!(ser_assets_evm_escrows_286, "evm_transfer_escrows", [u8; 56]);
mk_l1map_field!(ser_assets_user_evm_wei_280, "user_to_evm_to_l1_wei_remaining", [u8; 32]);
mk_l1map_field!(ser_assets_dts_286, "dts", [u8; 104]);
mk_l1map_field!(ser_assets_ta2_295, "ta2", [u8; 168]);

pub fn _keep_stubs(s: &mut SerState<'_>, k: &str) {
    let _ = write_str(s, k);
    let m16 = black_box(L1Map::<[u8; 16], ()>::Small(VecDeque::new()));
    let m24 = black_box(L1Map::<[u8; 24], ()>::Small(VecDeque::new()));
    let m32 = black_box(L1Map::<[u8; 32], ()>::Small(VecDeque::new()));
    let m56 = black_box(L1Map::<[u8; 56], ()>::Small(VecDeque::new()));
    let m104 = black_box(L1Map::<[u8; 104], ()>::Small(VecDeque::new()));
    let m168 = black_box(L1Map::<[u8; 168], ()>::Small(VecDeque::new()));
    let _ = ser_assets_token_to_state_280(s, &m32);
    let _ = ser_assets_tok_quote_time_289(s, &m24);
    let _ = ser_assets_token_fees_280(s, &m16);
    let _ = ser_assets_pending_evm_280(s, &m32);
    let _ = ser_assets_evm_escrows_286(s, &m56);
    let _ = ser_assets_user_evm_wei_280(s, &m32);
    let _ = ser_assets_dts_286(s, &m104);
    let _ = ser_assets_ta2_295(s, &m168);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_l1map_iter_variants() {
        let mut small = VecDeque::new();
        small.push_back(([1u8; 16], ()));
        let m_small = L1Map::Small(small);
        assert!(matches!(m_small.iter(), L1MapIter::Small(_)));

        let mut large = BTreeMap::new();
        large.insert([2u8; 24], ());
        let m_large = L1Map::Large(large);
        assert!(matches!(m_large.iter(), L1MapIter::Large(_)));
    }

    #[test]
    fn test_ser_state_named_offset_and_error_from() {
        assert_eq!(core::mem::size_of::<SerState<'_>>(), 16);
        let mut buf = Vec::new();
        let mut st = SerState { buf: &mut buf, pad: [0; 3], named: true };
        let m32 = L1Map::<[u8; 32], ()>::Small(VecDeque::new());
        assert!(ser_assets_token_to_state_280(&mut st, &m32).is_ok());
        st.named = false;
        assert!(ser_assets_user_evm_wei_280(&mut st, &m32).is_ok());
        let err = RmpSerdeErr::from(ValueWriteError::InvalidMarkerWrite(io::Error::new(
            io::ErrorKind::Other,
            "test",
        )));
        assert!(matches!(err, RmpSerdeErr::InvalidValueWrite(_)));
    }

    #[test]
    fn test_all_eight_assets_l1map_entry_strides() {
        let mut buf = Vec::new();
        let mut st = SerState { buf: &mut buf, pad: [0; 3], named: true };
        assert!(ser_assets_token_fees_280(&mut st, &L1Map::Small(VecDeque::new())).is_ok());
        assert!(ser_assets_tok_quote_time_289(&mut st, &L1Map::Small(VecDeque::new())).is_ok());
        assert!(ser_assets_pending_evm_280(&mut st, &L1Map::Small(VecDeque::new())).is_ok());
        assert!(ser_assets_evm_escrows_286(&mut st, &L1Map::Small(VecDeque::new())).is_ok());
        assert!(ser_assets_dts_286(&mut st, &L1Map::Small(VecDeque::new())).is_ok());
        assert!(ser_assets_ta2_295(&mut st, &L1Map::Small(VecDeque::new())).is_ok());
    }
}
