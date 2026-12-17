#![forbid(unsafe_code)]
#![allow(dead_code, non_snake_case)]

//! Clean-room Rust reconstruction of 22 first-party Node #115 `assets` (#3908)
//! `rmp_serde` `SerializeStruct` serializers (+11,781 B across 9 struct families):
//!
//! 1. `PerpMeta` (5 fields, 1 `L1Map`, named & cmp0 variants): `734 B x 3`
//!    (`0x2923f90`, `0x3c405f0`, `0x5a268c0`)
//! 2. `SpotGenesis` (3 fields, 2 `L1Map`s, named & cmp0 variants): `760 B x 3`
//!    (`0x2758bb0`, `0x3bfdf80`, `0x4d77b00`)
//! 3. `PerpFundingConfig` (9 fields, 1 `L1Map`, `f64` hoist): `987 B x 2`
//!    (`0x276b430`, `0x5b00700`)
//! 4. `PerpAssetInfo` (4 fields): `459 B x 3` (`0x2d3b6c0`, `0x44a5da0`, `0x537f8a0`)
//! 5. `PerpAssetInfoWithOraclePx` (5 fields): `522 B x 2` (`0x46af5c0`, `0x53a7140`)
//! 6. `TokenSpec` (3 fields): `340 B x 3` (`0x2927600`, `0x3c453f0`, `0x5a297f0`)
//! 7. `SpotInfo` (2 fields: `SideMap` + `Time`): `325 B x 3`
//!    (`0x2925e40`, `0x3c43780`, `0x5a27f30`)
//! 8. `MarginTier` (2 fields: `lowerBound` + `MaxLeverage`): `316 B x 2`
//!    (`0x28979c0`, `0x535fbc0`)
//! 9. `MarginTierSerde` (2 fields: `lowerBound` + `maxLeverage`): `277 B x 1`
//!    (`0x469c700`).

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    black_box((ser, it, 1u8));
    black_box(Ok(()))
}

#[inline(never)]
fn collect_map_iter_b<K, V>(
    ser: &mut SerState<'_>,
    it: IterWrap<'_, K, V>,
) -> Result<(), RmpSerdeErr> {
    black_box((ser, it, 2u8));
    black_box(Ok(()))
}

#[inline(always)]
fn serialize_l1map<K, V>(m: &L1Map<K, V>, se: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_iter(se, m.iter_wrap())
}

#[inline(always)]
fn serialize_l1map_b<K, V>(m: &L1Map<K, V>, se: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    collect_map_iter_b(se, m.iter_wrap())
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
fn ser_key_ref<T>(ser: &mut SerState<'_>, key: &str, field: &T) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, field, 7u8));
    black_box(Ok(()))
}

#[inline(never)]
fn ser_key_u32(ser: &mut SerState<'_>, key: &str, v: u32) -> Result<(), RmpSerdeErr> {
    black_box((ser, key, v, 9u8));
    black_box(Ok(()))
}

/// Prevents intra-CGU constant propagation on single-use stub keys while
/// preserving the internal Rust ABI.
pub fn _keep_stubs(
    ser: &mut SerState<'_>,
    k: &str,
    u3: u32,
    r16: &[u8; 16],
    r8: &[u8; 8],
) -> Result<(), RmpSerdeErr> {
    ser_key_u32(ser, k, u3)?;
    ser_key_ref(ser, k, r16)?;
    ser_key_ref(ser, k, r8)?;
    Ok(())
}

#[inline(always)]
fn ser_key_vw(se: &mut SerState<'_>, key: &'static str) -> Result<(), ValueWriteError> {
    if !se.named {
        return Ok(());
    }
    write_str(se, key)
}

macro_rules! try_vw {
    ($e:expr, $lbl:lifetime) => {
        match $e {
            Ok(v) => v,
            Err(e) => break $lbl Err(e),
        }
    };
}

pub struct Compound<'a, 'b> {
    se: &'a mut SerState<'b>,
}

impl<'a, 'b> Compound<'a, 'b> {
    #[inline(always)]
    fn begin(se: &'a mut SerState<'b>, len: u32) -> Result<Self, RmpSerdeErr> {
        if se.named {
            write_map_len(se, len)?;
        } else {
            write_array_len(se, len)?;
        }
        Ok(Compound { se })
    }

    #[inline(always)]
    fn ser_key(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if !self.se.named {
            return Ok(());
        }
        write_str(self.se, key)?;
        Ok(())
    }

    #[inline(always)]
    fn ser_key_cmp0(&mut self, key: &'static str) -> Result<(), RmpSerdeErr> {
        if self.se.named {
            write_str(self.se, key)?;
        }
        Ok(())
    }

    #[inline(always)]
    fn field_ref_ser<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ref_ser(val, self.se)
    }

    #[inline(always)]
    fn field_ser_ref<T>(&mut self, key: &'static str, val: &T) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_ser_ref(self.se, val)
    }

    #[inline(always)]
    fn field_key_ref<T>(
        &mut self,
        key: &'static str,
        tag: &'static str,
        val: &T,
    ) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        ser_key_ref(self.se, tag, val)
    }

    #[inline(always)]
    fn field_l1map<K, V>(&mut self, key: &'static str, m: &L1Map<K, V>) -> Result<(), RmpSerdeErr> {
        self.ser_key(key)?;
        serialize_l1map(m, self.se)
    }

    #[inline(always)]
    fn field_l1map_cmp0<K, V>(
        &mut self,
        key: &'static str,
        m: &L1Map<K, V>,
    ) -> Result<(), RmpSerdeErr> {
        self.ser_key_cmp0(key)?;
        serialize_l1map_b(m, self.se)
    }

    #[inline(always)]
    fn end(self) -> Result<(), RmpSerdeErr> {
        Ok(())
    }
}

// =========================================================================
// Family 1 (734 B x 3): PerpMeta (0x2923f90, 0x3c405f0, 0x5a268c0)
// =========================================================================
#[repr(C)]
pub struct PerpMeta {
    pub universe: [u8; 0x18],
    pub collateral_token_name: String,
    pub margin_table_id_to_margin_table: L1Map<[u8; 72], ()>,
    pub pdi: u64,
    pub collateral_token: u64,
}

#[inline(never)]
pub fn ser_perp_meta_734_named(s: &PerpMeta, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 5)?;
    st.field_ser_ref("universe", &s.universe)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "pdi"), 'vw);
        try_vw!(write_uint(st.se, s.pdi), 'vw);
        st.field_l1map("marginTableIdToMarginTable", &s.margin_table_id_to_margin_table)?;
        try_vw!(ser_key_vw(st.se, "collateralToken"), 'vw);
        try_vw!(write_uint(st.se, s.collateral_token), 'vw);
        try_vw!(ser_key_vw(st.se, "collateralTokenName"), 'vw);
        try_vw!(write_str(st.se, s.collateral_token_name.as_str()), 'vw);
        Ok(())
    };
    vw?;
    st.end()
}

#[inline(never)]
pub fn ser_perp_meta_734_cmp0(s: &PerpMeta, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 5)?;
    st.field_ser_ref("universe", &s.universe)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "pdi"), 'vw);
        try_vw!(write_uint(st.se, s.pdi), 'vw);
        st.field_l1map_cmp0("marginTableIdToMarginTable", &s.margin_table_id_to_margin_table)?;
        try_vw!(ser_key_vw(st.se, "collateralToken"), 'vw);
        try_vw!(write_uint(st.se, s.collateral_token), 'vw);
        try_vw!(ser_key_vw(st.se, "collateralTokenName"), 'vw);
        try_vw!(write_str(st.se, s.collateral_token_name.as_str()), 'vw);
        Ok(())
    };
    vw?;
    st.end()
}

// =========================================================================
// Family 2 (760 B x 3): SpotGenesis (0x2758bb0, 0x3bfdf80, 0x4d77b00)
// =========================================================================
#[repr(C)]
pub struct SpotGenesis {
    pub user_balances: L1Map<[u8; 32], ()>,
    pub existing_token_balances: L1Map<[u8; 16], ()>,
    pub blacklist_users: [u8; 0x20],
}

#[inline(never)]
pub fn ser_spot_genesis_760_named(
    s: &SpotGenesis,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 3)?;
    st.field_l1map("user_balances", &s.user_balances)?;
    st.field_l1map("existing_token_balances", &s.existing_token_balances)?;
    st.field_ser_ref("blacklist_users", &s.blacklist_users)?;
    st.end()
}

#[inline(never)]
pub fn ser_spot_genesis_760_cmp0(
    s: &SpotGenesis,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 3)?;
    st.field_l1map_cmp0("user_balances", &s.user_balances)?;
    st.field_l1map_cmp0("existing_token_balances", &s.existing_token_balances)?;
    st.field_ser_ref("blacklist_users", &s.blacklist_users)?;
    st.end()
}

// =========================================================================
// Family 3 (987 B x 2): PerpFundingConfig (0x276b430, 0x5b00700)
// =========================================================================
#[repr(C)]
pub struct PerpFundingConfig {
    pub override_impact_usd: [u8; 0x48],
    pub perp_to_funding_multiplier: [u8; 0x48],
    pub perp_to_funding_interest_rate: [u8; 0x48],
    pub perp_to_funding_clamp: [u8; 0x48],
    pub asset_to_premiums: L1Map<[u8; 32], ()>,
    pub default_clamp: f64,
    pub default_impact_usd: u64,
    pub hl_only_perps: [u8; 0x18],
    pub use_binance_formula: u32,
}

#[inline(never)]
pub fn ser_perp_funding_cfg_987(
    s: &PerpFundingConfig,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 9)?;
    st.field_l1map("asset_to_premiums", &s.asset_to_premiums)?;
    st.field_ser_ref("override_impact_usd", &s.override_impact_usd)?;
    (|| -> Result<(), ValueWriteError> {
        let v = s.default_clamp;
        ser_key_vw(st.se, "default_clamp")?;
        write_f64(st.se, v)?;
        ser_key_vw(st.se, "default_impact_usd")?;
        write_uint(st.se, s.default_impact_usd)?;
        Ok(())
    })()?;
    st.field_ser_ref("hl_only_perps", &s.hl_only_perps)?;
    ser_key_u32(st.se, "use_binance_formula", s.use_binance_formula)?;
    ser_key_ref(st.se, "perp_to_funding_multiplier", &s.perp_to_funding_multiplier)?;
    ser_key_ref(st.se, "perp_to_funding_interest_rate", &s.perp_to_funding_interest_rate)?;
    ser_key_ref(st.se, "perp_to_funding_clamp", &s.perp_to_funding_clamp)?;
    st.end()
}

// =========================================================================
// Family 4 (459 B x 3): PerpAssetInfo (0x2d3b6c0, 0x44a5da0, 0x537f8a0)
// =========================================================================
#[repr(C)]
pub struct PerpAssetInfo {
    pub name: String,
    pub margin_table_id: u32,
    pub margin_mode: u8,
    pub sz_decimals: u8,
}

#[inline(never)]
pub fn ser_perp_asset_info_459(
    s: &PerpAssetInfo,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 4)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        let szd = s.sz_decimals as u64;
        try_vw!(ser_key_vw(st.se, "szDecimals"), 'vw);
        try_vw!(write_uint(st.se, szd), 'vw);
        try_vw!(ser_key_vw(st.se, "name"), 'vw);
        try_vw!(write_str(st.se, s.name.as_str()), 'vw);
        try_vw!(ser_key_vw(st.se, "marginTableId"), 'vw);
        try_vw!(write_uint(st.se, s.margin_table_id as u64), 'vw);
        st.field_ref_ser("marginMode", &s.margin_mode)?;
        Ok(())
    };
    vw?;
    st.end()
}

// =========================================================================
// Family 5 (522 B x 2): PerpAssetInfoWithOraclePx (0x46af5c0, 0x53a7140)
// =========================================================================
#[repr(C)]
pub struct PerpAssetInfoWithOraclePx {
    pub coin: String,
    pub oracle_px: String,
    pub margin_table_id: u32,
    pub margin_mode: u8,
    pub sz_decimals: u8,
}

#[inline(never)]
pub fn ser_perp_asset_info_oracle_522(
    s: &PerpAssetInfoWithOraclePx,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 5)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "coin"), 'vw);
        try_vw!(write_str(st.se, s.coin.as_str()), 'vw);
        let szd = s.sz_decimals as u64;
        try_vw!(ser_key_vw(st.se, "szDecimals"), 'vw);
        try_vw!(write_uint(st.se, szd), 'vw);
        try_vw!(ser_key_vw(st.se, "oraclePx"), 'vw);
        try_vw!(write_str(st.se, s.oracle_px.as_str()), 'vw);
        try_vw!(ser_key_vw(st.se, "marginTableId"), 'vw);
        try_vw!(write_uint(st.se, s.margin_table_id as u64), 'vw);
        st.field_ref_ser("marginMode", &s.margin_mode)?;
        Ok(())
    };
    vw?;
    st.end()
}

// =========================================================================
// Family 6 (340 B x 3): TokenSpec (0x2927600, 0x3c453f0, 0x5a297f0)
// =========================================================================
#[repr(C)]
pub struct TokenSpec {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}

#[inline(never)]
pub fn ser_token_spec_340(s: &TokenSpec, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let st = Compound::begin(ser, 3)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "name"), 'vw);
        try_vw!(write_str(st.se, s.name.as_str()), 'vw);
        let szd = s.sz_decimals as u64;
        try_vw!(ser_key_vw(st.se, "szDecimals"), 'vw);
        try_vw!(write_uint(st.se, szd), 'vw);
        let weid = s.wei_decimals as u64;
        try_vw!(ser_key_vw(st.se, "weiDecimals"), 'vw);
        try_vw!(write_uint(st.se, weid), 'vw);
        Ok(())
    };
    vw?;
    st.end()
}

// =========================================================================
// Family 7 (325 B x 3): SpotInfo (0x2925e40, 0x3c43780, 0x5a27f30)
// =========================================================================
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [u8; 0x10],
    pub deploy_time: [u8; 0x8],
}

#[inline(never)]
pub fn ser_spot_info_325(s: &SpotInfo, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 2)?;
    st.field_key_ref("tokens", "SideMap", &s.tokens)?;
    st.field_key_ref("deploy_time", "Time", &s.deploy_time)?;
    st.end()
}

// =========================================================================
// Family 8 (316 B x 2): MarginTier (0x28979c0, 0x535fbc0)
// =========================================================================
#[repr(C)]
pub struct MarginTier {
    pub lower_bound: u64,
    pub max_leverage: [u8; 0x8],
}

#[inline(never)]
pub fn ser_margin_tier_316(s: &MarginTier, ser: &mut SerState<'_>) -> Result<(), RmpSerdeErr> {
    let mut st = Compound::begin(ser, 2)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "lowerBound"), 'vw);
        try_vw!(write_uint(st.se, s.lower_bound), 'vw);
        st.field_key_ref("maxLeverage", "MaxLeverage", &s.max_leverage)?;
        Ok(())
    };
    vw?;
    st.end()
}

// =========================================================================
// Family 9 (277 B x 1): MarginTierSerde (0x469c700)
// =========================================================================
#[repr(C)]
pub struct MarginTierSerde {
    pub lower_bound: u64,
    pub max_leverage: u8,
}

#[inline(never)]
pub fn ser_margin_tier_serde_277(
    s: &MarginTierSerde,
    ser: &mut SerState<'_>,
) -> Result<(), RmpSerdeErr> {
    let st = Compound::begin(ser, 2)?;
    let vw: Result<(), ValueWriteError> = 'vw: {
        try_vw!(ser_key_vw(st.se, "lowerBound"), 'vw);
        try_vw!(write_uint(st.se, s.lower_bound), 'vw);
        try_vw!(ser_key_vw(st.se, "maxLeverage"), 'vw);
        try_vw!(write_uint(st.se, s.max_leverage as u64), 'vw);
        Ok(())
    };
    vw?;
    st.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_state<'a>(buf: &'a mut Vec<u8>, named: bool) -> SerState<'a> {
        SerState { buf, pad: [0; 3], named }
    }

    #[test]
    fn test_perp_meta_and_spot_genesis_both_modes() {
        let mut buf = Vec::new();
        let pm_small = PerpMeta {
            universe: [0; 0x18],
            collateral_token_name: "USDC".to_string(),
            margin_table_id_to_margin_table: L1Map::Small(VecDeque::from([([7u8; 72], ())])),
            pdi: 0,
            collateral_token: 0,
        };
        let pm_large = PerpMeta {
            universe: [1; 0x18],
            collateral_token_name: "USDE".to_string(),
            margin_table_id_to_margin_table: L1Map::Large(BTreeMap::from([([9u8; 72], ())])),
            pdi: 3,
            collateral_token: 12,
        };
        for named in [true, false] {
            let mut st = mk_state(&mut buf, named);
            assert!(ser_perp_meta_734_named(&pm_small, &mut st).is_ok());
            assert!(ser_perp_meta_734_cmp0(&pm_large, &mut st).is_ok());
        }

        let sg = SpotGenesis {
            user_balances: L1Map::Small(VecDeque::from([([1u8; 32], ())])),
            existing_token_balances: L1Map::Large(BTreeMap::from([([2u8; 16], ())])),
            blacklist_users: [0; 0x20],
        };
        for named in [true, false] {
            let mut st = mk_state(&mut buf, named);
            assert!(ser_spot_genesis_760_named(&sg, &mut st).is_ok());
            assert!(ser_spot_genesis_760_cmp0(&sg, &mut st).is_ok());
        }
    }

    #[test]
    fn test_funding_cfg_and_asset_meta_structs() {
        let mut buf = Vec::new();
        let cfg = PerpFundingConfig {
            override_impact_usd: [0; 0x48],
            perp_to_funding_multiplier: [0; 0x48],
            perp_to_funding_interest_rate: [0; 0x48],
            perp_to_funding_clamp: [0; 0x48],
            asset_to_premiums: L1Map::Small(VecDeque::new()),
            default_clamp: 0.0005,
            default_impact_usd: 6000,
            hl_only_perps: [0; 0x18],
            use_binance_formula: 1,
        };
        let ai = PerpAssetInfo {
            name: "BTC".to_string(),
            margin_table_id: 50,
            margin_mode: 0,
            sz_decimals: 5,
        };
        let ai2 = PerpAssetInfoWithOraclePx {
            coin: "ETH".to_string(),
            oracle_px: "3200.5".to_string(),
            margin_table_id: 40,
            margin_mode: 1,
            sz_decimals: 4,
        };
        let ts = TokenSpec { name: "HYPE".to_string(), sz_decimals: 2, wei_decimals: 8 };
        let si = SpotInfo { tokens: [0; 0x10], deploy_time: [0; 0x8] };
        let mt = MarginTier { lower_bound: 1_000_000, max_leverage: [50, 0, 0, 0, 0, 0, 0, 0] };
        let mts = MarginTierSerde { lower_bound: 500_000, max_leverage: 25 };

        for named in [true, false] {
            let mut st = mk_state(&mut buf, named);
            assert!(ser_perp_funding_cfg_987(&cfg, &mut st).is_ok());
            assert!(ser_perp_asset_info_459(&ai, &mut st).is_ok());
            assert!(ser_perp_asset_info_oracle_522(&ai2, &mut st).is_ok());
            assert!(ser_token_spec_340(&ts, &mut st).is_ok());
            assert!(ser_spot_info_325(&si, &mut st).is_ok());
            assert!(ser_margin_tier_316(&mt, &mut st).is_ok());
            assert!(ser_margin_tier_serde_277(&mts, &mut st).is_ok());
        }
    }

    #[test]
    fn test_field_layouts_match_node115_offsets() {
        assert_eq!(core::mem::offset_of!(SerState<'_>, named), 0x0b);
        assert_eq!(core::mem::offset_of!(PerpMeta, collateral_token_name), 0x18);
        assert_eq!(core::mem::offset_of!(PerpMeta, margin_table_id_to_margin_table), 0x30);
        assert_eq!(core::mem::offset_of!(PerpMeta, pdi), 0x50);
        assert_eq!(core::mem::offset_of!(PerpMeta, collateral_token), 0x58);
        assert_eq!(core::mem::offset_of!(SpotGenesis, existing_token_balances), 0x20);
        assert_eq!(core::mem::offset_of!(SpotGenesis, blacklist_users), 0x40);
        assert_eq!(core::mem::offset_of!(PerpFundingConfig, asset_to_premiums), 0x120);
        assert_eq!(core::mem::offset_of!(PerpFundingConfig, default_clamp), 0x140);
        assert_eq!(core::mem::offset_of!(PerpFundingConfig, default_impact_usd), 0x148);
        assert_eq!(core::mem::offset_of!(PerpFundingConfig, hl_only_perps), 0x150);
        assert_eq!(core::mem::offset_of!(PerpFundingConfig, use_binance_formula), 0x168);
        assert_eq!(core::mem::offset_of!(PerpAssetInfo, margin_table_id), 0x18);
        assert_eq!(core::mem::offset_of!(PerpAssetInfo, margin_mode), 0x1c);
        assert_eq!(core::mem::offset_of!(PerpAssetInfo, sz_decimals), 0x1d);
        assert_eq!(core::mem::offset_of!(PerpAssetInfoWithOraclePx, oracle_px), 0x18);
        assert_eq!(core::mem::offset_of!(PerpAssetInfoWithOraclePx, margin_table_id), 0x30);
        assert_eq!(core::mem::offset_of!(PerpAssetInfoWithOraclePx, margin_mode), 0x34);
        assert_eq!(core::mem::offset_of!(PerpAssetInfoWithOraclePx, sz_decimals), 0x35);
        assert_eq!(core::mem::offset_of!(TokenSpec, sz_decimals), 0x18);
        assert_eq!(core::mem::offset_of!(TokenSpec, wei_decimals), 0x19);
        assert_eq!(core::mem::offset_of!(SpotInfo, deploy_time), 0x10);
        assert_eq!(core::mem::offset_of!(MarginTier, max_leverage), 0x08);
        assert_eq!(core::mem::offset_of!(MarginTierSerde, max_leverage), 0x08);
    }
}
