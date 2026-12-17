#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Node #115 `abci` (`#3923`) `L1Map` MessagePack (`rmp_serde`) field
//! serializers and `L1Map::serialize` entrypoints (Wave 2).
//! Zero external dependencies; compiled with `rustc 1.95.0 --edition=2021`
//! `-C opt-level=3 -C overflow-checks=true`.

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[repr(C)]
pub struct SerState<'a> {
    pub buf: &'a mut Vec<u8>,
    pub pad: [u8; 3],
    pub named: bool,
}

#[repr(u64)]
pub enum WriteErr {
    InvalidMarkerWrite(u64) = 0,
    InvalidDataWrite(u64) = 1,
}

pub enum RmpSerdeErr {
    InvalidValueWrite(WriteErr),
    UnknownLength,
    DepthLimitExceeded,
    ExtraUnit,
    Syntax(String),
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
fn write_str_stub(ser: &mut SerState<'_>, s: &str) -> Result<(), WriteErr> {
    black_box((ser, s));
    black_box(Ok(()))
}

#[inline(never)]
fn collect_map_s16(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 16], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s16(m: &L1Map<[u8; 16], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s16(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s24(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 24], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s24(m: &L1Map<[u8; 24], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s24(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s32(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s32(m: &L1Map<[u8; 32], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s32(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s48(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 48], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s48(m: &L1Map<[u8; 48], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s48(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s56(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 56], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s56(m: &L1Map<[u8; 56], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s56(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s80(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 80], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s80(m: &L1Map<[u8; 80], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s80(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s96(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 96], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s96(m: &L1Map<[u8; 96], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s96(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s104(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 104], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s104(m: &L1Map<[u8; 104], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s104(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s112(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 112], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s112(m: &L1Map<[u8; 112], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s112(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s160(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 160], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s160(m: &L1Map<[u8; 160], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s160(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s168(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 168], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s168(m: &L1Map<[u8; 168], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s168(ser, m.iter_wrap())
}

#[inline(never)]
fn collect_map_s208(ser: &mut SerState<'_>, it: IterWrap<'_, [u8; 208], ()>) -> Result<(), RmpSerdeErr> {
    black_box((ser, it));
    black_box(Ok(()))
}

#[inline]
fn serialize_l1map_s208(m: &L1Map<[u8; 208], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_s208(ser, m.iter_wrap())
}

#[inline(never)]
pub fn l1map_pub_s16(m: &L1Map<[u8; 16], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s16(m, ser)
}

#[inline(never)]
pub fn l1map_pub_s24(m: &L1Map<[u8; 24], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s24(m, ser)
}

#[inline(never)]
pub fn l1map_pub_s48(m: &L1Map<[u8; 48], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s48(m, ser)
}

#[inline(never)]
pub fn l1map_pub_s56(m: &L1Map<[u8; 56], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s56(m, ser)
}

#[inline(never)]
pub fn l1map_pub_s80(m: &L1Map<[u8; 80], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s80(m, ser)
}

#[inline(never)]
pub fn l1map_pub_s96(m: &L1Map<[u8; 96], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s96(m, ser)
}

#[inline(never)]
pub fn l1map_pub_s104(m: &L1Map<[u8; 104], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s104(m, ser)
}

#[inline(never)]
pub fn l1map_pub_s112(m: &L1Map<[u8; 112], ()>, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    serialize_l1map_s112(m, ser)
}

#[inline(never)]
fn l1map_dyn_s32(ser: &mut SerState<'_>, key: &str, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, key).map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s32(m, ser)
}

#[inline(never)]
fn l1map_fld_s16_quote_token_to_status(ser: &mut SerState<'_>, m: &L1Map<[u8; 16], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "quote_token_to_status").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s16(m, ser)
}

#[inline(never)]
fn l1map_fld_s16_token_fees_collected(ser: &mut SerState<'_>, m: &L1Map<[u8; 16], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "token_fees_collected").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s16(m, ser)
}

#[inline(never)]
fn l1map_fld_s16_token_to_approx_usdc_pxs(ser: &mut SerState<'_>, m: &L1Map<[u8; 16], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "token_to_approx_usdc_pxs").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s16(m, ser)
}

#[inline(never)]
fn l1map_fld_s24_token_to_first_time_enabled_as_quote(ser: &mut SerState<'_>, m: &L1Map<[u8; 24], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "token_to_first_time_enabled_as_quote").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s24(m, ser)
}

#[inline(never)]
fn l1map_fld_s32_extra_destination_fractions(ser: &mut SerState<'_>, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "extra_destination_fractions").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s32(m, ser)
}

#[inline(never)]
fn l1map_fld_s32_put(ser: &mut SerState<'_>, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "put").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s32(m, ser)
}

#[inline(never)]
fn l1map_fld_s32_token_to_pending_evm_contract(ser: &mut SerState<'_>, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "token_to_pending_evm_contract").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s32(m, ser)
}

#[inline(never)]
fn l1map_fld_s32_user_to_evm_to_l1_wei_remaining(ser: &mut SerState<'_>, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "user_to_evm_to_l1_wei_remaining").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s32(m, ser)
}

#[inline(never)]
fn l1map_fld_s32_uts(ser: &mut SerState<'_>, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "uts").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s32(m, ser)
}

#[inline(never)]
fn l1map_fld_s32_validator_to_staged_rewards(ser: &mut SerState<'_>, m: &L1Map<[u8; 32], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "validator_to_staged_rewards").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s32(m, ser)
}

#[inline(never)]
fn l1map_fld_s48_token_name_to_canonical_deployer(ser: &mut SerState<'_>, m: &L1Map<[u8; 48], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "token_name_to_canonical_deployer").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s48(m, ser)
}

#[inline(never)]
fn l1map_fld_s48_uaR(ser: &mut SerState<'_>, m: &L1Map<[u8; 48], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "uaR").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s48(m, ser)
}

#[inline(never)]
fn l1map_fld_s48_user_states(ser: &mut SerState<'_>, m: &L1Map<[u8; 48], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "user_states").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s48(m, ser)
}

#[inline(never)]
fn l1map_fld_s48_user_to_display_name(ser: &mut SerState<'_>, m: &L1Map<[u8; 48], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "user_to_display_name").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s48(m, ser)
}

#[inline(never)]
fn l1map_fld_s48_user_to_scheduled_cancel(ser: &mut SerState<'_>, m: &L1Map<[u8; 48], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "user_to_scheduled_cancel").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s48(m, ser)
}

#[inline(never)]
fn l1map_fld_s48_validator_to_state(ser: &mut SerState<'_>, m: &L1Map<[u8; 48], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "validator_to_state").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s48(m, ser)
}

#[inline(never)]
fn l1map_fld_s56_collected_builder_fees(ser: &mut SerState<'_>, m: &L1Map<[u8; 56], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "collected_builder_fees").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s56(m, ser)
}

#[inline(never)]
fn l1map_fld_s56_evm_transfer_escrows(ser: &mut SerState<'_>, m: &L1Map<[u8; 56], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "evm_transfer_escrows").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s56(m, ser)
}

#[inline(never)]
fn l1map_fld_s56_retired_signers(ser: &mut SerState<'_>, m: &L1Map<[u8; 56], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "retired_signers").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s56(m, ser)
}

#[inline(never)]
fn l1map_fld_s56_user_to_evm_state(ser: &mut SerState<'_>, m: &L1Map<[u8; 56], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "user_to_evm_state").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s56(m, ser)
}

#[inline(never)]
fn l1map_fld_s56_vpv(ser: &mut SerState<'_>, m: &L1Map<[u8; 56], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "vpv").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s56(m, ser)
}

#[inline(never)]
fn l1map_fld_s80_u(ser: &mut SerState<'_>, m: &L1Map<[u8; 80], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "u").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s80(m, ser)
}

#[inline(never)]
fn l1map_fld_s104_dts(ser: &mut SerState<'_>, m: &L1Map<[u8; 104], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "dts").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s104(m, ser)
}

#[inline(never)]
fn l1map_fld_s160_proposals(ser: &mut SerState<'_>, m: &L1Map<[u8; 160], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "proposals").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s160(m, ser)
}

#[inline(never)]
fn l1map_fld_s168_ta2(ser: &mut SerState<'_>, m: &L1Map<[u8; 168], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "ta2").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s168(m, ser)
}

#[inline(never)]
fn l1map_fld_s208_vlt(ser: &mut SerState<'_>, m: &L1Map<[u8; 208], ()>) -> Result<(), RmpSerdeErr> {
    if ser.named {
        write_str_stub(ser, "vlt").map_err(RmpSerdeErr::InvalidValueWrite)?;
    }
    serialize_l1map_s208(m, ser)
}

pub fn instantiate_all(ser: &mut SerState<'_>) {
    let m_16: L1Map<[u8; 16], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_24: L1Map<[u8; 24], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_32: L1Map<[u8; 32], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_48: L1Map<[u8; 48], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_56: L1Map<[u8; 56], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_80: L1Map<[u8; 80], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_96: L1Map<[u8; 96], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_104: L1Map<[u8; 104], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_112: L1Map<[u8; 112], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_160: L1Map<[u8; 160], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_168: L1Map<[u8; 168], ()> = black_box(L1Map::Small(VecDeque::new()));
    let m_208: L1Map<[u8; 208], ()> = black_box(L1Map::Small(VecDeque::new()));
    let _ = black_box(l1map_pub_s16(&m_16, ser));
    let _ = black_box(l1map_pub_s24(&m_24, ser));
    let _ = black_box(l1map_pub_s48(&m_48, ser));
    let _ = black_box(l1map_pub_s56(&m_56, ser));
    let _ = black_box(l1map_pub_s80(&m_80, ser));
    let _ = black_box(l1map_pub_s96(&m_96, ser));
    let _ = black_box(l1map_pub_s104(&m_104, ser));
    let _ = black_box(l1map_pub_s112(&m_112, ser));
    let _ = black_box(l1map_dyn_s32(ser, black_box("dyn_key"), &m_32));
    let _ = black_box(l1map_fld_s16_quote_token_to_status(ser, &m_16));
    let _ = black_box(l1map_fld_s16_token_fees_collected(ser, &m_16));
    let _ = black_box(l1map_fld_s16_token_to_approx_usdc_pxs(ser, &m_16));
    let _ = black_box(l1map_fld_s24_token_to_first_time_enabled_as_quote(ser, &m_24));
    let _ = black_box(l1map_fld_s32_extra_destination_fractions(ser, &m_32));
    let _ = black_box(l1map_fld_s32_put(ser, &m_32));
    let _ = black_box(l1map_fld_s32_token_to_pending_evm_contract(ser, &m_32));
    let _ = black_box(l1map_fld_s32_user_to_evm_to_l1_wei_remaining(ser, &m_32));
    let _ = black_box(l1map_fld_s32_uts(ser, &m_32));
    let _ = black_box(l1map_fld_s32_validator_to_staged_rewards(ser, &m_32));
    let _ = black_box(l1map_fld_s48_token_name_to_canonical_deployer(ser, &m_48));
    let _ = black_box(l1map_fld_s48_uaR(ser, &m_48));
    let _ = black_box(l1map_fld_s48_user_states(ser, &m_48));
    let _ = black_box(l1map_fld_s48_user_to_display_name(ser, &m_48));
    let _ = black_box(l1map_fld_s48_user_to_scheduled_cancel(ser, &m_48));
    let _ = black_box(l1map_fld_s48_validator_to_state(ser, &m_48));
    let _ = black_box(l1map_fld_s56_collected_builder_fees(ser, &m_56));
    let _ = black_box(l1map_fld_s56_evm_transfer_escrows(ser, &m_56));
    let _ = black_box(l1map_fld_s56_retired_signers(ser, &m_56));
    let _ = black_box(l1map_fld_s56_user_to_evm_state(ser, &m_56));
    let _ = black_box(l1map_fld_s56_vpv(ser, &m_56));
    let _ = black_box(l1map_fld_s80_u(ser, &m_80));
    let _ = black_box(l1map_fld_s104_dts(ser, &m_104));
    let _ = black_box(l1map_fld_s160_proposals(ser, &m_160));
    let _ = black_box(l1map_fld_s168_ta2(ser, &m_168));
    let _ = black_box(l1map_fld_s208_vlt(ser, &m_208));
    let _ = black_box(write_str_stub(ser, black_box("keep_write_str_live")));
}
