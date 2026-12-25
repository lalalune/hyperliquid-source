//! Node #115 clearinghouse execution routines for perpetual trade sizing (`0x447fe90`),
//! perpetual fill settlement (`0x44859a0`), and spot fill settlement (`0x3c0c8b0`),
//! including exact stale/missing/zero/negative oracle handling and partial/full/flip/underwater
//! close semantics (`RE-007`, issue `#3916`).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! # Anchored Node #115 FDEs
//! - `0x447fe90..0x44810cf` (4,671 B): `Clearinghouse::max_trade_sz_with_and_without_margin_table_sz`
//!   - `0x42051d0..0x420536a` (410 B): position-or-default lookup
//!   - `0x421a520..0x421a67b` (347 B): 8-address privileged check
//!   - `0x3c43150..0x3c432f4` (420 B): margin table resolution (`id < 50` built-in vs custom)
//!   - `0x38b4f80..0x38b52ff` (895 B): `tier_for_leverage` (reverse walk)
//!   - `0x38b4e20..0x38b4f7a` (346 B): `first_tier`
//!   - `0x3beb980..0x3bebd62` (994 B): `cross_margin_totals`
//!   - `0x3beb700..0x3beb972` (626 B): `available_margin`
//!   - `0x448b800..0x448b967` (359 B): `Position::margin_summary`
//!   - `0x38b54b0..0x38b55f3` (323 B): `maintenance_margin`
//!   - `0x38b5300..0x38b54a9` (425 B): `backstop_margin`
//!   - `0x4483920..0x4483baa` (650 B): open-order margin debit
//!   - `0x14ca350..0x14ca3e4` (148 B): safe non-negative float division (`1e-15` floor)
//! - `0x44859a0..0x448678d` (3,565 B): `Clearinghouse::apply_trade`
//!   - `0x42020f0..0x4202455` (869 B): per-side fee debit + default position materialization
//!   - `0x4472010..0x4472b92` (2,946 B): position update, `recent_oi`, post-trade margin invariant
//!   - `0x42040f0..0x42044cc` (988 B): position apply wrapper (`clearinghouse.rs:1537:109`)
//!   - `0x448bc30..0x448c925` (3,317 B): `Position::apply_trade` (cross & isolated partial/full/flip/underwater)
//!   - `0x4206f70..0x4207104` (404 B): `nonzero_count`, `absolute_sizes`, size change dispatch
//!   - `0x4483500..0x4483860` (864 B) & `0x44831a0..0x44834f3` (851 B): open-order leverage aggregate updates
//! - `0x3c0c8b0..0x3c0daee` (4,670 B): `SpotClearinghouse::apply_trade`
//!   - `0x3c479c0..0x3c47ad5` (277 B): base wei scale & checked gross notional
//!   - `0x3c4b280..0x3c4b30c` (140 B): `10^(wei_decimals - sz_decimals)`
//!   - `0x3d4e450..0x3d4e558` (264 B): spot fee class / class-2 exemption
//!   - `0x3d4e560..0x3d4e8ff` (927 B): `SpotFillDeltaAccumulator::record_side_fill`
//!   - `0x3d4e900..0x3d4eb5e` (606 B): deployer fee share (`rate = units / 100_000`, `<= 1.01`, `quote_halted` zero)

use std::collections::{BTreeMap, BTreeSet};

use crate::margin_user_state::{
    MarginRequirement, BUILTIN_MARGIN_TABLE_ID_LIMIT, HIP3_PERP_ASSET_STRIDE,
};
use crate::spot_clearinghouse::{
    saturating_floor_u64, SpotClearinghouse, SpotClearinghouseError, SpotFillDeltaAccumulator,
    SpotSideFillInput,
};
use crate::Address;

/// Size of a single `#115` oracle table row in bytes (`96 = 0x60`; `mark_px` lives at `+0x20`).
pub const ORACLE_ROW_BYTES: usize = 96;

/// Divisor floor (`1e-15`) at `.rodata 0x459ba0` used in `0x447fe90` and `0x14ca350`.
pub const SAFE_DIV_FLOOR: f64 = 1e-15;

/// Negative numerator zero-snap bound (`-1e-15`) at `.rodata 0x458fa0` used in `0x14ca350`.
pub const SAFE_DIV_NEG_EPS: f64 = -1e-15;

/// Deployer fee share denominator (`100_000.0`) at `.rodata 0x459510` in `0x3d4e900`.
pub const DEPLOYER_SHARE_DENOM: f64 = 100_000.0;

/// Deployer fee share upper rate cap (`1.01`) at `.rodata 0x4590b8` in `0x3d4e900`.
pub const DEPLOYER_SHARE_MAX_RATE: f64 = 1.01;

/// Exact 8 privileged addresses hard-coded in `#115` `0x421a520..0x421a67b`.
pub const PRIVILEGED_ADDRESSES: [Address; 8] = [
    [
        0x01, 0x04, 0x61, 0xc1, 0x4e, 0x14, 0x6a, 0xc3, 0x5f, 0xe4, 0x22, 0x71, 0xbd, 0xc1, 0x13,
        0x4e, 0xe3, 0x1c, 0x70, 0x3a,
    ],
    [
        0x31, 0xca, 0x83, 0x95, 0xcf, 0x83, 0x7d, 0xe0, 0x8b, 0x24, 0xda, 0x3f, 0x66, 0x0e, 0x77,
        0x76, 0x1d, 0xfb, 0x97, 0x4b,
    ],
    [
        0x76, 0x84, 0x84, 0xf7, 0xe2, 0xeb, 0xb6, 0x75, 0xc5, 0x78, 0x38, 0x36, 0x6c, 0x02, 0xae,
        0x99, 0xba, 0x2a, 0x9b, 0x08,
    ],
    [
        0xc6, 0x4c, 0xc0, 0x0b, 0x46, 0x10, 0x1b, 0xd4, 0x0a, 0xa1, 0xc3, 0x12, 0x11, 0x95, 0xe8,
        0x5c, 0x0b, 0x09, 0x18, 0xd8,
    ],
    [
        0x07, 0xbe, 0xd5, 0xc0, 0x83, 0x06, 0xe0, 0x26, 0x79, 0x7e, 0x5e, 0xa9, 0x3c, 0x29, 0x3a,
        0xbc, 0x56, 0x73, 0xc2, 0xad,
    ],
    [
        0x93, 0xe2, 0x55, 0x1d, 0x82, 0x1d, 0xda, 0x10, 0x80, 0xa3, 0x72, 0xf0, 0xb0, 0x4b, 0x86,
        0x46, 0x83, 0x20, 0x33, 0x3d,
    ],
    [
        0xa1, 0x50, 0x99, 0xa3, 0x0b, 0xbf, 0x2e, 0x68, 0x94, 0x2d, 0x6f, 0x4c, 0x43, 0xd7, 0x0d,
        0x04, 0xfa, 0xea, 0xb0, 0xa0,
    ],
    [
        0xdf, 0xc2, 0x4b, 0x07, 0x7b, 0xc1, 0x42, 0x5a, 0xd1, 0xde, 0xa7, 0x5b, 0xcb, 0x6f, 0x81,
        0x58, 0xe1, 0x0d, 0xf3, 0x03,
    ],
];

/// Reconstructs `#115` `0x421a520`: returns `true` iff `user` matches one of the 8 privileged addresses.
pub fn is_privileged_address(user: &Address) -> bool {
    PRIVILEGED_ADDRESSES.contains(user)
}

/// Trade side (`0` = Bid, `1` = Ask).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TradeSide {
    Bid = 0,
    Ask = 1,
}

impl TradeSide {
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn is_ask(self) -> bool {
        matches!(self, Self::Ask)
    }
}

/// Full 96-byte `#115` `OracleRow` representation.
///
/// `#115` `0x447fe90` and `0x44859a0` (and their callees `0x3beb980`, `0x3beb700`, `0x4472010`)
/// read ONLY `mark_px` at offset `+0x20`. The spot/external prices (`+0x00`, `+0x40`) and all
/// 12-byte timestamps (`+0x10..+0x1c`, `+0x30..+0x3c`, `+0x50..+0x5c`) are never consulted during
/// clearinghouse trade sizing or settlement, and `0x3c0c8b0` reads zero oracle rows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OraclePriceRow {
    pub spot_px: i64,
    pub spot_ts_secs: u64,
    pub mark_px: i64,
    pub mark_ts_secs: u64,
    pub ext_px: i64,
    pub ext_ts_secs: u64,
}

impl OraclePriceRow {
    pub const fn with_mark(mark_px: i64) -> Self {
        Self {
            spot_px: mark_px,
            spot_ts_secs: 0,
            mark_px,
            mark_ts_secs: 0,
            ext_px: mark_px,
            ext_ts_secs: 0,
        }
    }
}

/// Exact `#115` hardware divide-by-zero sites inside `0x447fe90`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivideByZeroSite {
    /// `0x448003f`/`0x4480046`: `tier.cap / (oracle_px as u64)` when `tier.cap.is_some()`.
    TierCap,
    /// `0x4480c43`/`0x4480c4a`: `open_order_debit * leverage / (oracle_px as u64)` on `Resting`
    /// orders (executed unconditionally for `kind == Resting`, even when `reduce_only` or `privileged`).
    OpenOrderDebit,
}

/// Fault / panic outcomes mirroring exact `#115` trap sites across `0x447fe90`, `0x44859a0`, `0x3c0c8b0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClearinghouseFault {
    /// `oracle.rs:433:18` (`0x448107a`, `0x4472b5d`, `0x3beb962`, `0x3bebd50`).
    OracleIndexOutOfBounds { local_index: usize, len: usize },
    /// `perp_meta.rs:163:38` (`0x4480d7c`, `0x420535d`, `0x420240c`, `0x42044b2`).
    PerpMetaOutOfBounds { asset: u64 },
    /// Hardware `#DE` integer divide by zero in `0x447fe90` when `oracle_px == 0`.
    DivideByZero { site: DivideByZeroSite },
    /// `position.rs:204:57` (`0x448b800`): `mark_px < 0` or `mark_px * szi` signed overflow.
    InvalidMarkOrNotionalOverflow,
    /// `user_state.rs:89:60` (`0x3beb700` at `0x3beb949`, Location `0x6476570`): `available_margin`
    /// requested with `is_isolated = true` on an existing cross position (`pos.is_isolated == false`).
    ExpectedIsolatedPosition,
    /// `clearinghouse.rs:1537:109` (`0x42044bf`): `0x448bc30` returned tag `2` (overflow or negative price/cap).
    PositionApplyRejected,
    /// `margin_table.rs:139:57` (`0x38b4e20`): empty margin table.
    EmptyMarginTable,
    /// `margin_table.rs:145:105` (`0x38b54b0`, `0x38b5300`): no tier with `lower_bound <= ntl`.
    NoMatchingTier { ntl: u64 },
    /// `perp_meta.rs:247:72` (`0x3c43150`): custom margin table ID `>= 50` not found.
    UnknownMarginTableId(u32),
    /// Zero leverage / divisor.
    ZeroLeverage,
    /// `qtys/mod.rs:847:1` (`0x4481087`, `0x3beb924`, `0x4472b6d`): negative margin used or `i64::MIN` abs.
    NegativeMarginUsed(i64),
    /// `0x44866df`: fee debit/rebate/referral/builder/trial exceeded `i64::MAX`.
    NegativeFeeComponent,
    /// `0x4486706` / `0x4472b2b`: `lots` or `|szi|` exceeded `i64::MAX`.
    LotsOutOfSignedRange,
    /// `0x4472b50`: `(|new_szi| - |old_szi|) * price` overflowed `i64` or `price >= 2^63`.
    NotionalChangeOverflow,
    /// `0x3c0da2f` / `0x3c47abf`: spot pair index out of bounds.
    SpotPairOutOfBounds { pair: usize, len: usize },
    /// `0x3c47ab2` / `0x3d4e78a` / `0x3d4eb51`: spot token index out of bounds.
    SpotTokenOutOfBounds { token: usize, len: usize },
    /// `0x3c47aa5` / `0x3c4b2fe`: invalid token decimals (`wei_decimals < sz_decimals` or `> 19`).
    SpotInvalidDecimals,
    /// `0x3c0d9ab` / `0x3c0d9fb` / `0x3d4e797..0x3d4e88e`: checked `u64` overflow in spot settlement.
    SpotArithmeticOverflow,
    /// `0x3c0d9df` / `0x3c0d9ec`: checked `u64` underflow in spot settlement.
    SpotBalanceUnderflow,
}

/// Exact `#115` finite-clamped `f64 -> i64` truncation (`0x459808`, `0x459360`, `0x458e50`).
#[inline]
pub fn finite_clamp_i64(v: f64) -> i64 {
    if !v.is_finite() {
        return 0;
    }
    let clamped = v.clamp(i64::MIN as f64, 9_223_372_036_854_775_808.0);
    if clamped > 9_223_372_036_854_774_784.0 {
        i64::MAX
    } else if clamped.is_nan() {
        0
    } else {
        clamped as i64
    }
}

/// Reconstructs `#115` `0x14ca350..0x14ca3e4`: safe non-negative float division with `1e-15` divisor floor.
#[inline]
pub fn safe_div_nonneg(num: f64, den: f64) -> Option<f64> {
    if !num.is_finite() || !den.is_finite() {
        return None;
    }
    let num = if num < 0.0 && num > SAFE_DIV_NEG_EPS {
        0.0
    } else {
        num
    };
    if num < 0.0 || den < SAFE_DIV_FLOOR {
        return None;
    }
    let q = num / den;
    if q.is_finite() {
        Some(q)
    } else {
        None
    }
}

/// Single tier entry in a `#115` `MarginTable`, including the optional upper notional cap at `+0/+8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TradeTierRow {
    pub lower_bound: u64,
    pub cap: Option<u64>,
    pub maintenance_deduction: u64,
    pub max_leverage: u8,
}

/// Ordered margin table matching `#115` `0x38b4e20`, `0x38b4f80`, `0x38b54b0`, `0x38b5300`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradeMarginTable {
    pub tiers: Vec<TradeTierRow>,
}

impl TradeMarginTable {
    pub fn first_tier(&self) -> Result<&TradeTierRow, ClearinghouseFault> {
        self.tiers.first().ok_or(ClearinghouseFault::EmptyMarginTable)
    }

    /// Reconstructs `#115` `0x38b4f80`: reverse scan for last tier with `max_leverage >= leverage`.
    pub fn tier_for_leverage(&self, leverage: u32) -> Option<&TradeTierRow> {
        self.tiers
            .iter()
            .rev()
            .find(|t| u32::from(t.max_leverage) >= leverage)
    }

    /// Highest tier with `lower_bound <= ntl`.
    pub fn tier_for_ntl(&self, ntl: u64) -> Result<&TradeTierRow, ClearinghouseFault> {
        self.tiers
            .iter()
            .rev()
            .find(|t| t.lower_bound <= ntl)
            .ok_or(ClearinghouseFault::NoMatchingTier { ntl })
    }

    /// Reconstructs `#115` `0x38b54b0`: `(ntl / (2 * lev)).saturating_sub(deduction)`.
    pub fn maintenance_margin(&self, ntl: u64) -> Result<(u64, bool), ClearinghouseFault> {
        let tier = self.tier_for_ntl(ntl)?;
        let denom = u64::from(tier.max_leverage) * 2;
        if denom == 0 {
            return Err(ClearinghouseFault::ZeroLeverage);
        }
        let raw = ntl / denom;
        match raw.checked_sub(tier.maintenance_deduction) {
            Some(v) => Ok((v, false)),
            None => Ok((0, true)),
        }
    }

    /// Reconstructs `#115` `0x38b5300`: `((2 * ntl) - (4 * lev * ded)) / (6 * lev)`.
    pub fn backstop_margin(&self, ntl: u64) -> Result<(u64, bool), ClearinghouseFault> {
        let tier = self.tier_for_ntl(ntl)?;
        let lev = u64::from(tier.max_leverage);
        if lev == 0 {
            return Err(ClearinghouseFault::ZeroLeverage);
        }
        let mut saturated = false;
        let two_ntl = match ntl.checked_mul(2) {
            Some(v) => v,
            None => {
                saturated = true;
                u64::MAX
            }
        };
        let ded_term = (lev * 4).saturating_mul(tier.maintenance_deduction);
        let num = match two_ntl.checked_sub(ded_term) {
            Some(v) => v,
            None => {
                saturated = true;
                0
            }
        };
        Ok((num / (lev * 6), saturated))
    }
}

/// Margin table registry mirroring `#115` `0x3c43150`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TradeMarginTableStore {
    pub custom: BTreeMap<u32, TradeMarginTable>,
}

impl TradeMarginTableStore {
    pub fn resolve(&self, id: u32) -> Result<TradeMarginTable, ClearinghouseFault> {
        if id < BUILTIN_MARGIN_TABLE_ID_LIMIT {
            if id == 0 {
                return Ok(TradeMarginTable { tiers: Vec::new() });
            }
            Ok(TradeMarginTable {
                tiers: vec![TradeTierRow {
                    lower_bound: 0,
                    cap: None,
                    maintenance_deduction: 0,
                    max_leverage: id as u8,
                }],
            })
        } else {
            self.custom
                .get(&id)
                .cloned()
                .ok_or(ClearinghouseFault::UnknownMarginTableId(id))
        }
    }
}

/// Per-asset metadata in `#115` `Clearinghouse.meta`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpAssetMeta {
    pub margin_table_id: u32,
    pub only_isolated: bool,
}

/// 64-byte `#115` perpetual `Position` record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerpPosition {
    pub is_isolated: bool,
    pub leverage: u32,
    pub raw_usd: i64,
    pub szi: i64,
    pub funding_a: i64,
    pub funding_b: i64,
    pub funding_c: i64,
    pub entry_ntl: u64,
    pub margin_table_id: u32,
}

/// User account state inside `#115` `Clearinghouse.user_states`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerpUserAccount {
    pub cross_balance: i64,
    pub positions: BTreeMap<u64, PerpPosition>,
}

impl PerpUserAccount {
    pub fn nonzero_position_count(&self) -> usize {
        self.positions.values().filter(|p| p.szi != 0).count()
    }
}

/// Per-asset open-order exposure row inside `#115` `Clearinghouse + 0xa8`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenOrderAssetRow {
    pub mark_px: u64,
    pub side_values: [u64; 2],
    pub side_quantities: [u64; 2],
    pub size: i64,
    pub leverage: u32,
}

/// Per-user open-order leverage ledger inside `#115` `Clearinghouse + 0xa8`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenOrderUserLedger {
    pub assets: BTreeMap<u64, OpenOrderAssetRow>,
    pub aggregate: u64,
}

/// Reconstructs `#115` open-order row margin used by `0x4483920`, `0x4483500`, `0x44831a0`.
pub fn open_order_row_margin(row: &OpenOrderAssetRow) -> Result<u64, ClearinghouseFault> {
    if row.leverage == 0 {
        return Err(ClearinghouseFault::ZeroLeverage);
    }
    let (same_val, opp_val, opp_sz) = if row.size > 0 {
        (row.side_values[0], row.side_values[1], row.side_quantities[1])
    } else {
        (row.side_values[1], row.side_values[0], row.side_quantities[0])
    };
    let pos_abs = row.size.unsigned_abs();
    let (pos_ntl, ntl_bad) = match pos_abs.checked_mul(row.mark_px) {
        Some(v) if v < i64::MAX as u64 => (v, false),
        _ => (0, true),
    };

    let mut keep_val = same_val;
    if opp_sz > 0 && opp_sz <= opp_val && !ntl_bad {
        let unit = opp_val / opp_sz;
        if let (Some(rem_sz), Some(rem_val)) = (
            opp_sz.checked_sub(pos_abs.saturating_mul(2)),
            opp_val.checked_sub(pos_ntl.saturating_mul(2)),
        ) {
            if let Some(scaled) = unit.checked_mul(rem_sz) {
                if scaled < i64::MAX as u64 {
                    let opp_excess = scaled.min(rem_val);
                    if opp_excess > keep_val {
                        keep_val = opp_excess;
                    }
                }
            }
        }
    }

    Ok(keep_val / u64::from(row.leverage))
}

/// Perpetual clearinghouse state consumed by `0x447fe90` and `0x44859a0`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PerpClearinghouseState {
    pub dex_id: u64,
    pub is_main_dex: bool,
    /// Node #115 `CH + 0x408` / `CH + 0x3c0`: optional HIP-3 per-asset fee scale table
    /// (`asset -> (multiplier, kind_tag)`).
    /// - When `is_main_dex == true`: ignored; `0x44859a0` passes `(0.0, false)`.
    /// - When `is_main_dex == false` and `None` (`CH + 0x408 != LIMIT + 1`):
    ///   `0x4485c68..0x4485cf3` passes `(5.0, true)` (`.rodata 0x4593d0`).
    /// - When `is_main_dex == false` and `Some(map)` (`CH + 0x408 == LIMIT + 1`):
    ///   missing assets pass `(1.0, false)` (`.rodata 0x4592b0`); found `(mult, kind)`
    ///   passes `(0.0, false)` if `kind == 3`, else `(mult, kind == 0)`.
    pub hip3_fee_scales: Option<BTreeMap<u64, (f64, u8)>>,
    pub max_cross_leverage: u8,
    pub asset_metas: Vec<PerpAssetMeta>,
    pub oracle_rows: Vec<OraclePriceRow>,
    pub margin_tables: TradeMarginTableStore,
    pub accounts: BTreeMap<Address, PerpUserAccount>,
    pub open_orders: BTreeMap<Address, OpenOrderUserLedger>,
    pub absolute_sizes: BTreeMap<u64, i64>,
    pub recent_oi: BTreeMap<u64, i64>,
    pub active_users: BTreeSet<Address>,
    pub touched_users: BTreeSet<Address>,
    pub fee_counter_a: i64,
    pub fee_counter_b: u64,
}

impl PerpClearinghouseState {
    fn meta_for_asset(&self, asset: u64) -> Result<PerpAssetMeta, ClearinghouseFault> {
        let dex = asset / HIP3_PERP_ASSET_STRIDE as u64;
        let local = (asset % HIP3_PERP_ASSET_STRIDE as u64) as usize;
        if dex != self.dex_id {
            return Err(ClearinghouseFault::PerpMetaOutOfBounds { asset });
        }
        self.asset_metas
            .get(local)
            .copied()
            .ok_or(ClearinghouseFault::PerpMetaOutOfBounds { asset })
    }

    pub(crate) fn oracle_mark(&self, asset: u64) -> Result<i64, ClearinghouseFault> {
        let local = (asset % HIP3_PERP_ASSET_STRIDE as u64) as usize;
        self.oracle_rows
            .get(local)
            .map(|r| r.mark_px)
            .ok_or(ClearinghouseFault::OracleIndexOutOfBounds {
                local_index: local,
                len: self.oracle_rows.len(),
            })
    }

    /// Reconstructs `#115` `0x42051d0`: position lookup with default materialization when absent.
    pub fn position_or_default(
        &self,
        account: Option<&PerpUserAccount>,
        asset: u64,
    ) -> Result<PerpPosition, ClearinghouseFault> {
        if let Some(pos) = account.and_then(|a| a.positions.get(&asset)) {
            return Ok(*pos);
        }
        let meta = self.meta_for_asset(asset)?;
        let table = self.margin_tables.resolve(meta.margin_table_id)?;
        let first = table.first_tier()?;
        Ok(PerpPosition {
            is_isolated: meta.only_isolated,
            leverage: u32::from(first.max_leverage.min(20)),
            raw_usd: 0,
            szi: 0,
            funding_a: 0,
            funding_b: 0,
            funding_c: 0,
            entry_ntl: 0,
            margin_table_id: meta.margin_table_id,
        })
    }

    /// Reconstructs `#115` `0x448b800` on `PerpPosition` with `TradeMarginTableStore`.
    fn position_margin_summary(
        &self,
        pos: &PerpPosition,
        mark_px: i64,
        req: MarginRequirement,
        max_cross_lev: u8,
        diags: &mut Vec<&'static str>,
    ) -> Result<(i64, u64, u64), ClearinghouseFault> {
        if mark_px < 0 {
            return Err(ClearinghouseFault::InvalidMarkOrNotionalOverflow);
        }
        let ntli = mark_px
            .checked_mul(pos.szi)
            .ok_or(ClearinghouseFault::InvalidMarkOrNotionalOverflow)?;
        let ntl = ntli.unsigned_abs();

        let margin_req = match req {
            MarginRequirement::Zero => 0,
            MarginRequirement::Initial => {
                if pos.leverage == 0 {
                    return Err(ClearinghouseFault::ZeroLeverage);
                }
                ntl / u64::from(pos.leverage)
            }
            MarginRequirement::InitialCapped => {
                let eff = pos.leverage.min(u32::from(max_cross_lev));
                if eff == 0 {
                    return Err(ClearinghouseFault::ZeroLeverage);
                }
                ntl / u64::from(eff)
            }
            MarginRequirement::Maintenance => {
                let table = self.margin_tables.resolve(pos.margin_table_id)?;
                let (m, sat) = table.maintenance_margin(ntl)?;
                if sat {
                    diags.push("maint_sat");
                }
                m
            }
            MarginRequirement::Backstop => {
                let table = self.margin_tables.resolve(pos.margin_table_id)?;
                let (m, sat) = table.backstop_margin(ntl)?;
                if sat {
                    diags.push("backstop_sat");
                }
                m
            }
        };

        if pos.is_isolated {
            let av = match pos.raw_usd.checked_add(ntli) {
                Some(v) => v,
                None => {
                    diags.push("iso_av_sat");
                    pos.raw_usd.saturating_add(ntli)
                }
            };
            Ok((av, margin_req, ntl))
        } else {
            Ok((ntli, margin_req, ntl))
        }
    }

    /// Resolves `(fee_scale_multiplier, fee_scale_reduced)` matching `#115` `0x4485bab..0x4485cf3`.
    pub fn hip3_fee_scale_args(&self, asset: u64) -> (f64, bool) {
        if self.is_main_dex {
            return (0.0, false);
        }
        let Some(table) = &self.hip3_fee_scales else {
            return (5.0, true);
        };
        match table.get(&asset) {
            None => (1.0, false),
            Some(&(_, 3)) => (0.0, false),
            Some(&(mult, kind)) => (mult, kind == 0),
        }
    }

    /// Reconstructs `#115` `0x3beb980` (`include_isolated = false`), returning raw `u64` margin_used.
    pub fn cross_margin_totals(
        &self,
        account: Option<&PerpUserAccount>,
        req: MarginRequirement,
        max_cross_lev: u8,
        diags: &mut Vec<&'static str>,
    ) -> Result<(i64, u64), ClearinghouseFault> {
        let Some(acc) = account else {
            return Ok((0, 0));
        };
        let mut account_value = acc.cross_balance;
        let mut margin_required = 0u64;
        for (&asset, pos) in &acc.positions {
            if pos.is_isolated {
                continue;
            }
            let mark_px = self.oracle_mark(asset)?;
            let (ntli, req_u64, _ntl) =
                self.position_margin_summary(pos, mark_px, req, max_cross_lev, diags)?;
            account_value = match account_value.checked_add(ntli) {
                Some(v) => v,
                None => {
                    diags.push("cross_av_sat");
                    account_value.saturating_add(ntli)
                }
            };
            margin_required = match margin_required.checked_add(req_u64) {
                Some(v) => v,
                None => {
                    diags.push("cross_req_sat");
                    margin_required.saturating_add(req_u64)
                }
            };
        }
        Ok((account_value, margin_required))
    }

    /// Reconstructs `#115` `0x3beb700`: `available_margin` for cross (`isolated = false`) or isolated.
    pub fn available_margin(
        &self,
        account: Option<&PerpUserAccount>,
        is_isolated: bool,
        asset: u64,
        req: MarginRequirement,
        diags: &mut Vec<&'static str>,
    ) -> Result<i64, ClearinghouseFault> {
        if is_isolated {
            let Some(pos) = account.and_then(|a| a.positions.get(&asset)) else {
                return Ok(0);
            };
            if !pos.is_isolated {
                return Err(ClearinghouseFault::ExpectedIsolatedPosition);
            }
            let mark_px = self.oracle_mark(asset)?;
            let (av, req_u64, _) = self.position_margin_summary(pos, mark_px, req, 0, diags)?;
            let req_i64 = i64::try_from(req_u64)
                .map_err(|_| ClearinghouseFault::NegativeMarginUsed(req_u64 as i64))?;
            Ok(match av.checked_sub(req_i64) {
                Some(v) => v,
                None => {
                    diags.push("avail_sub_sat");
                    av.saturating_sub(req_i64)
                }
            })
        } else {
            let (av, req_u64) = self.cross_margin_totals(account, req, 0, diags)?;
            let req_i64 = i64::try_from(req_u64)
                .map_err(|_| ClearinghouseFault::NegativeMarginUsed(req_u64 as i64))?;
            Ok(match av.checked_sub(req_i64) {
                Some(v) => v,
                None => {
                    diags.push("avail_sub_sat");
                    av.saturating_sub(req_i64)
                }
            })
        }
    }

    /// Reconstructs `#115` `0x4483920`: open-order margin debit for `(user, asset, side)`.
    pub fn open_order_margin_debit(
        &self,
        user: &Address,
        asset: u64,
        side: TradeSide,
        diags: &mut Vec<&'static str>,
    ) -> Result<u64, ClearinghouseFault> {
        if is_privileged_address(user) {
            return Ok(0);
        }
        let Some(ledger) = self.open_orders.get(user) else {
            return Ok(0);
        };
        let Some(row) = ledger.assets.get(&asset) else {
            return Ok(ledger.aggregate);
        };
        if row.leverage == 0 {
            return Err(ClearinghouseFault::ZeroLeverage);
        }
        let side_margin = row.side_values[side.index()] / u64::from(row.leverage);
        let added = match ledger.aggregate.checked_add(side_margin) {
            Some(v) => v,
            None => {
                diags.push("oo_add_sat");
                u64::MAX
            }
        };
        let prev = open_order_row_margin(row)?;
        Ok(match added.checked_sub(prev) {
            Some(v) => v,
            None => {
                diags.push("oo_sub_sat");
                0
            }
        })
    }
}

/// Request kind passed to `#115` `0x447fe90` (`R9` argument).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaxTradeKind {
    /// `tag == 0`: immediate matching leg (does not deduct open-order margin debit).
    Match,
    /// `tag == 1`: resting order placement (subtracts open-order debit and always divides by `oracle_px`).
    Resting { lots: u64, reduce_only: bool },
}

/// Inputs to `#115` `0x447fe90` (`Clearinghouse::max_trade_sz_with_and_without_margin_table_sz`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MaxTradeRequest {
    pub asset: u64,
    pub user: Address,
    pub side: TradeSide,
    pub price: u64,
    pub kind: MaxTradeKind,
    pub fee_rate: f64,
    pub extra_balance: Option<i64>,
}

/// Output pair `(RAX, RDX)` of `#115` `0x447fe90` plus recorded saturation/diagnostic events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaxTradeOutcome {
    /// `RAX`: maximum trade size bounded by both margin capacity and tier notional cap.
    pub with_margin_table_sz: u64,
    /// `RDX`: maximum trade size bounded by margin capacity (after open-order debit on `Resting`).
    pub without_margin_table_sz: u64,
    /// Diagnostics emitted during evaluation.
    pub diagnostics: Vec<&'static str>,
}

/// Reconstructs `#115` `0x447fe90..0x44810cf`
/// (`Clearinghouse::max_trade_sz_with_and_without_margin_table_sz`).
pub fn max_trade_sz_with_and_without_margin_table_sz(
    ch: &PerpClearinghouseState,
    req: &MaxTradeRequest,
) -> Result<MaxTradeOutcome, ClearinghouseFault> {
    let mut diags = Vec::new();
    let account = ch.accounts.get(&req.user);
    let pos = ch.position_or_default(account, req.asset)?;
    let privileged = is_privileged_address(&req.user);

    let resting_non_ro = match req.kind {
        MaxTradeKind::Resting {
            lots,
            reduce_only: false,
        } => Some(lots),
        _ => None,
    };

    // 0x447ff3d..0x44800da: ordinary non-reduce-only Resting uses current meta margin_table_id;
    // Match, reduce_only, and privileged users retain the position's (possibly stale) margin_table_id.
    let table_id = if !privileged && resting_non_ro.is_some() {
        ch.meta_for_asset(req.asset)?.margin_table_id
    } else {
        pos.margin_table_id
    };

    let table = ch.margin_tables.resolve(table_id)?;
    let tier = match table.tier_for_leverage(pos.leverage) {
        Some(t) => *t,
        None => *table.first_tier()?,
    };

    // 0x447ffc1: oracle row bounds check (oracle.rs:433:18) and read ONLY +0x20 (mark_px).
    let oracle_px = ch.oracle_mark(req.asset)?;
    let oracle_u64 = oracle_px as u64;
    let abs_szi = pos.szi.unsigned_abs();
    let ask = req.side.is_ask();
    let closes_or_flat_bid = (pos.szi > 0) == ask; // matches 0x4480048: (szi > 0) ^ side == 0

    // 0x4480000..0x448029c: optional tier notional cap leg.
    let mut cap_sz: Option<u64> = None;
    if let Some(cap) = tier.cap {
        if oracle_u64 == 0 {
            return Err(ClearinghouseFault::DivideByZero {
                site: DivideByZeroSite::TierCap,
            });
        }
        let base_cap = cap / oracle_u64;
        let mut adjusted = if closes_or_flat_bid {
            match base_cap.checked_add(abs_szi) {
                Some(v) => v,
                None => {
                    diags.push("cap_add_0xc3");
                    0
                }
            }
        } else {
            base_cap.saturating_sub(abs_szi)
        };

        if let Some(lots) = resting_non_ro {
            let row = ch
                .open_orders
                .get(&req.user)
                .and_then(|u| u.assets.get(&req.asset));
            let side_val = row.map_or(0, |r| r.side_values[req.side.index()]);
            let side_qty = row.map_or(0, |r| r.side_quantities[req.side.index()]);
            let is_closing = pos.szi != 0 && (pos.szi > 0) == ask;
            let skip_deduct = if is_closing {
                let sum = match side_qty.checked_add(lots) {
                    Some(v) => v,
                    None => {
                        diags.push("cap_held_sat");
                        u64::MAX
                    }
                };
                sum <= abs_szi
            } else {
                false
            };
            if !skip_deduct {
                adjusted = adjusted.saturating_sub(side_val / oracle_u64);
            }
        }
        cap_sz = Some(adjusted);
    }

    // 0x44802b8: first tier leverage for 2x/3x losing-close slope.
    let first_tier_lev = table.first_tier()?.max_leverage;

    // 0x4480322: cross margin totals with InitialCapped (4) if isolated else Initial (1).
    let cross_req = if pos.is_isolated {
        MarginRequirement::InitialCapped
    } else {
        MarginRequirement::Initial
    };
    let (mut account_value, margin_used_u64) =
        ch.cross_margin_totals(account, cross_req, ch.max_cross_leverage, &mut diags)?;

    if let Some(extra) = req.extra_balance {
        account_value = match account_value.checked_add(extra) {
            Some(v) => v,
            None => {
                diags.push("extra_sat");
                account_value.saturating_add(extra)
            }
        };
    }

    // 0x4480371..0x4480901: capacity evaluation (AV < 0 returns 0.0 BEFORE checking margin_used >= 2^63).
    let cap_f = if account_value < 0 {
        0.0
    } else {
        let margin_used = i64::try_from(margin_used_u64)
            .map_err(|_| ClearinghouseFault::NegativeMarginUsed(margin_used_u64 as i64))?;

        // 0x44803a5..0x44803cf: isolated mark/account_value check.
        let mut iso_equity: Option<i64> = Some(0);
        if pos.is_isolated {
            if oracle_px < 0 {
                iso_equity = None;
            } else if let Some(mark_ntl) = oracle_px.checked_mul(pos.szi) {
                match pos.raw_usd.checked_add(mark_ntl) {
                    Some(eq) if eq >= 0 => iso_equity = Some(eq),
                    Some(_) => iso_equity = None,
                    None => {
                        diags.push("iso_add_0xc3");
                        iso_equity = None;
                    }
                }
            } else {
                iso_equity = None;
            }
        }

        if let Some(iso_val) = iso_equity {
            let available = account_value.wrapping_sub(margin_used);
            // 0x44803d5: unsigned u64 -> f64 cast of oracle_px and price.
            let oracle_f = oracle_u64 as f64;
            let price_f = req.price as f64;
            let diff_raw = oracle_f - price_f;
            let diff = if ask { -diff_raw } else { diff_raw };
            let cost = oracle_f / f64::from(pos.leverage) - diff.min(0.0);

            let is_open_or_same = pos.szi == 0 || (pos.szi > 0) != ask;
            if is_open_or_same {
                if !cost.is_finite() || cost < SAFE_DIV_FLOOR {
                    0.0
                } else {
                    let q = (available.max(0) as f64) / cost;
                    if q == f64::INFINITY {
                        0.0
                    } else {
                        q
                    }
                }
            } else {
                // Closing leg (0x44804bd..0x44808f7).
                let release_opt: Option<i64> = if pos.is_isolated {
                    Some(iso_val)
                } else {
                    // 0x44804cd..0x4480513: unsigned oracle_u64 * |szi| <= i64::MAX - 1
                    oracle_u64
                        .checked_mul(abs_szi)
                        .filter(|&p| p < i64::MAX as u64)
                        .map(|p| (p / u64::from(pos.leverage)) as i64)
                };

                let trade_opt = i64::try_from(req.price)
                    .ok()
                    .and_then(|p| p.checked_mul(pos.szi));
                let mark_opt = if oracle_px < 0 {
                    None
                } else {
                    oracle_px.checked_mul(pos.szi)
                };

                match (release_opt, trade_opt, mark_opt) {
                    (Some(release), Some(trade), Some(mark)) => {
                        let fee = if req.fee_rate > 0.0 {
                            req.fee_rate
                        } else {
                            0.0
                        };
                        let raw_charge = finite_clamp_i64((trade as f64) * fee);
                        let charge = raw_charge
                            .checked_abs()
                            .ok_or(ClearinghouseFault::NegativeMarginUsed(raw_charge))?;

                        let pnl = match trade.checked_sub(mark) {
                            Some(v) => v,
                            None => {
                                diags.push("close_pnl_sat");
                                trade.saturating_sub(mark)
                            }
                        };
                        let with_pnl = match release.checked_add(pnl) {
                            Some(v) => v,
                            None => {
                                diags.push("close_rel_sat");
                                release.saturating_add(pnl)
                            }
                        };
                        let close = match with_pnl.checked_sub(charge) {
                            Some(v) => v,
                            None => {
                                diags.push("close_fee_sat");
                                with_pnl.saturating_sub(charge)
                            }
                        };
                        let total = match available.checked_add(close) {
                            Some(v) => v,
                            None => {
                                diags.push("close_tot_sat");
                                available.saturating_add(close)
                            }
                        };
                        let gate = if pos.is_isolated { close } else { total };
                        let abs_szi_f = abs_szi as f64;
                        if gate >= 0 {
                            if !cost.is_finite() || cost < SAFE_DIV_FLOOR {
                                abs_szi_f
                            } else {
                                let extra_q = (total.max(0) as f64) / cost;
                                let extra_q = if extra_q == f64::INFINITY {
                                    0.0
                                } else {
                                    extra_q
                                };
                                abs_szi_f + extra_q
                            }
                        } else {
                            // 0x448067e: losing_close (recomputes available margin without extra_balance).
                            let fee_price = fee * price_f;
                            let avail_maint = ch.available_margin(
                                account,
                                pos.is_isolated,
                                req.asset,
                                MarginRequirement::Maintenance,
                                &mut diags,
                            )?;
                            if avail_maint > 0 {
                                let slope_2x = oracle_f / f64::from(u32::from(first_tier_lev) * 2)
                                    + diff
                                    - fee_price;
                                if slope_2x >= 0.0 {
                                    abs_szi_f
                                } else {
                                    let avail_init = ch.available_margin(
                                        account,
                                        pos.is_isolated,
                                        req.asset,
                                        MarginRequirement::Initial,
                                        &mut diags,
                                    )?;
                                    let slope_lev =
                                        oracle_f / f64::from(pos.leverage) + diff - fee_price;
                                    if avail_init < 0 || slope_lev >= 0.0 {
                                        0.0
                                    } else {
                                        let q = safe_div_nonneg(avail_init as f64, -slope_lev)
                                            .unwrap_or(0.0);
                                        if q > abs_szi_f {
                                            0.0
                                        } else {
                                            q
                                        }
                                    }
                                }
                            } else {
                                let avail_bs = ch.available_margin(
                                    account,
                                    pos.is_isolated,
                                    req.asset,
                                    MarginRequirement::Backstop,
                                    &mut diags,
                                )?;
                                if avail_bs < 0 {
                                    0.0
                                } else {
                                    let slope_3x =
                                        oracle_f / f64::from(u32::from(first_tier_lev) * 3)
                                            + diff
                                            - fee_price;
                                    if slope_3x >= 0.0 {
                                        abs_szi_f
                                    } else {
                                        let q = safe_div_nonneg(avail_bs as f64, -slope_3x)
                                            .unwrap_or(0.0);
                                        if q.is_nan() {
                                            abs_szi_f
                                        } else {
                                            abs_szi_f.min(q)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => 0.0,
                }
            }
        } else {
            0.0
        }
    };

    // 0x4480904..0x4480972: trunc + finite_clamp_i64 + max(0).
    let mut second = finite_clamp_i64(cap_f.trunc()).max(0) as u64;

    // 0x4480973..0x4480c54: Resting open-order margin debit.
    // Note: #115 ALWAYS executes `div oracle_u64` at 0x4480c31 for Resting orders,
    // even when reduce_only == true or privileged == true (where numerator == 0)!
    if let MaxTradeKind::Resting { lots, reduce_only } = req.kind {
        let debit_scaled = if reduce_only {
            0u64
        } else {
            let cur_szi = account
                .and_then(|a| a.positions.get(&req.asset))
                .map_or(0, |p| p.szi);
            let cur_abs = cur_szi.unsigned_abs();
            let held = ch
                .open_orders
                .get(&req.user)
                .and_then(|u| u.assets.get(&req.asset))
                .map_or(0, |r| r.side_quantities[req.side.index()]);
            let is_closing = cur_szi != 0 && (cur_szi > 0) == ask;
            let skip_debit = if is_closing {
                let sum = match held.checked_add(lots) {
                    Some(v) => v,
                    None => {
                        diags.push("oo_held_sat");
                        u64::MAX
                    }
                };
                sum <= cur_abs
            } else {
                false
            };
            if skip_debit {
                0u64
            } else {
                let debit = ch.open_order_margin_debit(&req.user, req.asset, req.side, &mut diags)?;
                debit.saturating_mul(u64::from(pos.leverage))
            }
        };
        if oracle_u64 == 0 {
            return Err(ClearinghouseFault::DivideByZero {
                site: DivideByZeroSite::OpenOrderDebit,
            });
        }
        second = second.saturating_sub(debit_scaled / oracle_u64);
    }

    let first = cap_sz.map_or(second, |c| c.min(second));
    Ok(MaxTradeOutcome {
        with_margin_table_sz: first,
        without_margin_table_sz: second,
        diagnostics: diags,
    })
}

// ============================================================================
// Target 2: 0x44859a0 (Clearinghouse::apply_trade) + 0x4472010 + 0x448bc30
// ============================================================================

/// Inputs passed to per-side perpetual fee quote (`0x3c15ba0`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PerpFeeQuoteInput {
    pub user: Address,
    pub side: TradeSide,
    pub is_taker: bool,
    pub notional: u64,
    pub mode: u8,
    pub fee_scale_multiplier: f64,
    pub fee_scale_reduced: bool,
}

/// Fee quote result returned by `#115` `0x3c15ba0` and consumed by `0x44859a0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerpFeeQuote {
    pub debit: u64,
    pub rebate: u64,
    pub trial: u64,
    pub referral: Option<u64>,
    pub builder: Option<u64>,
    pub distribution: [i64; 2],
}

/// Perpetual fill inputs for `#115` `0x44859a0` (`Clearinghouse::apply_trade`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpTradeFill {
    pub asset: u64,
    pub price: u64,
    pub lots: u64,
    pub notional: u64,
    pub taker_side: TradeSide,
    /// `[Bid user, Ask user]`.
    pub users: [Address; 2],
    pub mode: u8,
}

/// Outcome of `#115` `0x44859a0` (`Clearinghouse::apply_trade`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerpTradeOutcome {
    /// Per-side net fee passed to `0x4472010` (`0` for privileged exempt users).
    pub net_fees: [i64; 2],
    /// `[dist_a, dist_b]` passed to distributor `0x4479590`.
    pub distribution: [i64; 2],
    /// Diagnostics emitted during fee/position/margin-invariant execution.
    pub diagnostics: Vec<&'static str>,
}

/// Exact `#115` `0x448bc30` (`Position::apply_trade`): updates `pos` and returns updated `cash`.
pub fn position_apply_trade(
    pos: &mut PerpPosition,
    price: u64,
    delta: i64,
    mut cash: i64,
    floor: i64,
    mark_px_bits: u64,
    diags: &mut Vec<&'static str>,
) -> Result<i64, ClearinghouseFault> {
    if delta == 0 {
        return Ok(cash);
    }
    // 0x448bc47: unconditionally zero funding_c (+0x28).
    pos.funding_c = 0;

    let old_szi = pos.szi;
    let (test_szi, szi_ov) = match old_szi.checked_add(delta) {
        Some(v) => (v, false),
        None => {
            diags.push("pos_szi_sat");
            (old_szi.saturating_add(delta), true)
        }
    };
    if test_szi.signum() != old_szi.signum() {
        // 0x448bc85: zero funding_b (+0x20) on sign change or close to zero.
        pos.funding_b = 0;
    }

    if !pos.is_isolated {
        // 0x448bdde: cross position update.
        let new_szi = if szi_ov {
            diags.push("cross_szi_sat");
            old_szi.saturating_add(delta)
        } else {
            test_szi
        };
        pos.szi = new_szi;
        let price_i =
            i64::try_from(price).map_err(|_| ClearinghouseFault::PositionApplyRejected)?;
        let paid = price_i
            .checked_mul(delta)
            .ok_or(ClearinghouseFault::PositionApplyRejected)?;
        cash = match cash.checked_sub(paid) {
            Some(v) => v,
            None => {
                diags.push("cross_cash_sat");
                cash.saturating_sub(paid)
            }
        };
        return Ok(cash);
    }

    // Isolated position update (0x448bc96..0x448c543).
    let mut rem_delta = delta;
    let mut cur_szi = old_szi;
    let mut closed_to_zero = false;

    // Step A: closing leg when cur_szi != 0 and delta has opposite sign.
    if cur_szi != 0 && (rem_delta > 0) != (cur_szi > 0) {
        let abs_delta = rem_delta.unsigned_abs();
        let abs_szi = cur_szi.unsigned_abs();
        let close_abs = abs_delta.min(abs_szi);
        let close_delta = if rem_delta < 0 {
            let c = i64::try_from(close_abs)
                .map_err(|_| ClearinghouseFault::LotsOutOfSignedRange)?;
            -c
        } else {
            close_abs as i64
        };
        let price_i =
            i64::try_from(price).map_err(|_| ClearinghouseFault::PositionApplyRejected)?;
        let paid = price_i
            .checked_mul(close_delta)
            .ok_or(ClearinghouseFault::PositionApplyRejected)?;

        // Underwater check at trade price: raw_usd + price * cur_szi < 0 (0x448bd00..0x448bd25).
        let is_healthy = match price_i.checked_mul(cur_szi) {
            Some(val_at_trade) => {
                let eq = match pos.raw_usd.checked_add(val_at_trade) {
                    Some(v) => v,
                    None => {
                        diags.push("iso_eq_sat");
                        pos.raw_usd.saturating_add(val_at_trade)
                    }
                };
                eq >= 0
            }
            // 0x448bfb7: overflow when cur_szi > 0 treats as healthy; cur_szi < 0 treats as underwater.
            None => cur_szi > 0,
        };

        if is_healthy {
            // 0x448bd26..0x448bef5: proportional raw_usd release.
            let ratio = (close_abs as f64) / (abs_szi as f64);
            let share = finite_clamp_i64((pos.raw_usd as f64) * ratio);
            pos.raw_usd = match pos.raw_usd.checked_sub(share) {
                Some(v) => v,
                None => {
                    diags.push("iso_rel_sub_sat");
                    pos.raw_usd.saturating_sub(share)
                }
            };
            let with_share = match cash.checked_add(share) {
                Some(v) => v,
                None => {
                    diags.push("iso_cash_add_sat");
                    cash.saturating_add(share)
                }
            };
            cash = match with_share.checked_sub(paid) {
                Some(v) => v,
                None => {
                    diags.push("iso_cash_sub_sat");
                    with_share.saturating_sub(paid)
                }
            };
            if share.checked_sub(paid).is_none() {
                diags.push("iso_share_paid_sat");
            }
        } else {
            // 0x448bfc0..0x448bffc: underwater isolated close retains deficit inside raw_usd;
            // if flipping (abs_szi < abs_delta and cur_szi + close_delta == 0), sweeps raw_usd into cash!
            pos.raw_usd = match pos.raw_usd.checked_sub(paid) {
                Some(v) => v,
                None => {
                    diags.push("iso_uw_raw_sat");
                    pos.raw_usd.saturating_sub(paid)
                }
            };
            let after_close = match cur_szi.checked_add(close_delta) {
                Some(v) => v,
                None => {
                    diags.push("iso_uw_szi_sat");
                    cur_szi.saturating_add(close_delta)
                }
            };
            if abs_szi < abs_delta && after_close == 0 {
                cash = match cash.checked_add(pos.raw_usd) {
                    Some(v) => v,
                    None => {
                        diags.push("iso_uw_sweep_sat");
                        cash.saturating_add(pos.raw_usd)
                    }
                };
                pos.raw_usd = 0;
            }
        }

        rem_delta = match rem_delta.checked_sub(close_delta) {
            Some(v) => v,
            None => {
                diags.push("iso_rem_delta_sat");
                rem_delta.saturating_sub(close_delta)
            }
        };
        cur_szi = match cur_szi.checked_add(close_delta) {
            Some(v) => v,
            None => {
                diags.push("iso_cur_szi_sat");
                cur_szi.saturating_add(close_delta)
            }
        };
        pos.szi = cur_szi;
        if cur_szi == 0 && rem_delta == 0 {
            closed_to_zero = true;
        }
    }

    // Step B: open / increase leg when rem_delta != 0 and (cur_szi == 0 || same sign).
    if rem_delta != 0 && (cur_szi == 0 || (rem_delta > 0) == (cur_szi > 0)) {
        // 0x448c05a / 0x448c50a: unsigned u64 min/max against mark_px_bits!
        let eff_px = if rem_delta > 0 {
            price.min(mark_px_bits)
        } else {
            price.max(mark_px_bits)
        };
        let eff_i =
            i64::try_from(eff_px).map_err(|_| ClearinghouseFault::PositionApplyRejected)?;
        let val = eff_i
            .checked_mul(rem_delta)
            .ok_or(ClearinghouseFault::PositionApplyRejected)?;
        if pos.leverage == 0 {
            return Err(ClearinghouseFault::ZeroLeverage);
        }
        let margin_u64 = val.unsigned_abs() / u64::from(pos.leverage);
        let margin_i = i64::try_from(margin_u64)
            .map_err(|_| ClearinghouseFault::NegativeMarginUsed(margin_u64 as i64))?;

        pos.raw_usd = match pos.raw_usd.checked_add(margin_i) {
            Some(v) => v,
            None => {
                diags.push("iso_open_raw_add_sat");
                pos.raw_usd.saturating_add(margin_i)
            }
        };
        cash = match cash.checked_sub(margin_i) {
            Some(v) => v,
            None => {
                diags.push("iso_open_cash_sub_sat");
                cash.saturating_sub(margin_i)
            }
        };
        let price_i =
            i64::try_from(price).map_err(|_| ClearinghouseFault::PositionApplyRejected)?;
        let paid = price_i
            .checked_mul(rem_delta)
            .ok_or(ClearinghouseFault::PositionApplyRejected)?;
        cash = match cash.checked_sub(paid) {
            Some(v) => v,
            None => {
                diags.push("iso_open_paid_sat");
                cash.saturating_sub(paid)
            }
        };
        cur_szi = match cur_szi.checked_add(rem_delta) {
            Some(v) => v,
            None => {
                diags.push("iso_open_szi_sat");
                cur_szi.saturating_add(rem_delta)
            }
        };
        pos.szi = cur_szi;
        pos.raw_usd = match pos.raw_usd.checked_sub(val) {
            Some(v) => v,
            None => {
                diags.push("iso_open_val_sub_sat");
                pos.raw_usd.saturating_sub(val)
            }
        };
        cash = match cash.checked_add(val) {
            Some(v) => v,
            None => {
                diags.push("iso_open_val_add_sat");
                cash.saturating_add(val)
            }
        };
        closed_to_zero = cur_szi == 0;
    }

    // Step C: enforce cross cash >= floor (0x448c116..0x448c13f) and sweep raw_usd when szi == 0 (0x448c527).
    if cash < floor {
        let shortfall = match floor.checked_sub(cash) {
            Some(v) => v,
            None => {
                diags.push("iso_floor_diff_sat");
                floor.saturating_sub(cash)
            }
        };
        pos.raw_usd = match pos.raw_usd.checked_sub(shortfall) {
            Some(v) => v,
            None => {
                diags.push("iso_floor_raw_sat");
                pos.raw_usd.saturating_sub(shortfall)
            }
        };
        cash = floor;
    }

    if closed_to_zero {
        cash = match cash.checked_add(pos.raw_usd) {
            Some(v) => v,
            None => {
                diags.push("iso_zero_sweep_sat");
                cash.saturating_add(pos.raw_usd)
            }
        };
        pos.raw_usd = 0;
    }

    Ok(cash)
}

fn update_leverage_index_size(
    ch: &mut PerpClearinghouseState,
    user: &Address,
    asset: u64,
    new_szi: i64,
) -> Result<(), ClearinghouseFault> {
    let Some(ledger) = ch.open_orders.get_mut(user) else {
        return Ok(());
    };
    let Some(row) = ledger.assets.get_mut(&asset) else {
        return Ok(());
    };
    if row.size == new_szi {
        return Ok(());
    }
    let old_m = open_order_row_margin(row)?;
    row.size = new_szi;
    let new_m = open_order_row_margin(row)?;
    ledger.aggregate = ledger.aggregate.saturating_add(new_m).saturating_sub(old_m);
    Ok(())
}

pub(crate) fn update_leverage_index_leverage(
    ch: &mut PerpClearinghouseState,
    user: &Address,
    asset: u64,
    new_lev: u32,
) -> Result<(), ClearinghouseFault> {
    let Some(ledger) = ch.open_orders.get_mut(user) else {
        return Ok(());
    };
    let Some(row) = ledger.assets.get_mut(&asset) else {
        return Ok(());
    };
    if row.leverage == new_lev {
        return Ok(());
    }
    let old_m = open_order_row_margin(row)?;
    row.leverage = new_lev;
    let new_m = open_order_row_margin(row)?;
    ledger.aggregate = ledger.aggregate.saturating_sub(old_m).saturating_add(new_m);
    Ok(())
}

pub(crate) fn update_abs_size_and_exposure(
    ch: &mut PerpClearinghouseState,
    user: &Address,
    asset: u64,
    old_szi: i64,
    new_szi: i64,
    diags: &mut Vec<&'static str>,
) -> Result<(), ClearinghouseFault> {
    let old_abs = old_szi
        .checked_abs()
        .ok_or(ClearinghouseFault::LotsOutOfSignedRange)?;
    let new_abs = new_szi
        .checked_abs()
        .ok_or(ClearinghouseFault::LotsOutOfSignedRange)?;
    let entry = ch.absolute_sizes.entry(asset).or_default();
    let after_sub = match entry.checked_sub(old_abs) {
        Some(v) => v,
        None => {
            diags.push("abs_size_sub_sat");
            entry.saturating_sub(old_abs)
        }
    };
    *entry = match after_sub.checked_add(new_abs) {
        Some(v) => v,
        None => {
            diags.push("abs_size_add_sat");
            after_sub.saturating_add(new_abs)
        }
    };
    if old_szi != new_szi {
        update_leverage_index_size(ch, user, asset, new_szi)?;
    }
    Ok(())
}

/// Reconstructs `#115` `0x44859a0..0x448678d` (`Clearinghouse::apply_trade`) including
/// `0x42020f0`, `0x4472010`, `0x42040f0`, `0x448bc30`, `0x4206f70`, `0x4483500`, and `0x44831a0`.
pub fn apply_perp_trade<F>(
    ch: &mut PerpClearinghouseState,
    fill: &PerpTradeFill,
    mut fee_quote: F,
) -> Result<PerpTradeOutcome, ClearinghouseFault>
where
    F: FnMut(&PerpFeeQuoteInput) -> PerpFeeQuote,
{
    let mut diags = Vec::new();
    let mut net_fees = [0i64; 2];
    let mut dist = [0i64; 2];
    let mut any_privileged = false;

    for (side_idx, net_fee_slot) in net_fees.iter_mut().enumerate() {
        let side = if side_idx == 0 {
            TradeSide::Bid
        } else {
            TradeSide::Ask
        };
        let user = fill.users[side_idx];
        let privileged = is_privileged_address(&user);

        if !privileged {
            let (fee_scale_multiplier, fee_scale_reduced) = ch.hip3_fee_scale_args(fill.asset);
            let q = fee_quote(&PerpFeeQuoteInput {
                user,
                side,
                is_taker: side == fill.taker_side,
                notional: fill.notional,
                mode: fill.mode,
                fee_scale_multiplier,
                fee_scale_reduced,
            });
            let debit_i =
                i64::try_from(q.debit).map_err(|_| ClearinghouseFault::NegativeFeeComponent)?;
            let rebate_i =
                i64::try_from(q.rebate).map_err(|_| ClearinghouseFault::NegativeFeeComponent)?;
            let net = debit_i - rebate_i;
            *net_fee_slot = net;

            // 0x4485f03..0x4486207: mark touched + 0x42020f0 fee debit & default position creation.
            ch.touched_users.insert(user);
            let existed = ch
                .accounts
                .get(&user)
                .is_some_and(|a| a.positions.contains_key(&fill.asset));
            let default_pos = if existed {
                None
            } else {
                Some(ch.position_or_default(None, fill.asset)?)
            };
            let prev_nonzero = ch
                .accounts
                .get(&user)
                .map_or(0, PerpUserAccount::nonzero_position_count);

            let (old_szi, new_lev) = {
                let acc = ch.accounts.entry(user).or_default();
                let pos = acc
                    .positions
                    .entry(fill.asset)
                    .or_insert_with(|| default_pos.expect("default materialized"));
                if pos.is_isolated {
                    pos.raw_usd = match pos.raw_usd.checked_sub(net) {
                        Some(v) => v,
                        None => {
                            diags.push("fee_iso_sat");
                            pos.raw_usd.saturating_sub(net)
                        }
                    };
                } else {
                    acc.cross_balance = match acc.cross_balance.checked_sub(net) {
                        Some(v) => v,
                        None => {
                            diags.push("fee_cross_sat");
                            acc.cross_balance.saturating_sub(net)
                        }
                    };
                }
                (pos.szi, pos.leverage)
            };

            update_abs_size_and_exposure(ch, &user, fill.asset, old_szi, old_szi, &mut diags)?;
            if !existed {
                update_leverage_index_leverage(ch, &user, fill.asset, new_lev)?;
            }

            let post_nonzero = ch
                .accounts
                .get(&user)
                .map_or(0, PerpUserAccount::nonzero_position_count);
            if prev_nonzero == 0 && post_nonzero != 0 {
                ch.active_users.insert(user);
            } else if prev_nonzero != 0 && post_nonzero == 0 {
                ch.active_users.remove(&user);
            }

            // 0x448620f..0x44862df: fee_counter_a (+0x4a8) & distributor accumulation.
            for component in [
                Some(q.trial).filter(|&v| v != 0),
                q.referral,
                q.builder,
            ]
            .into_iter()
            .flatten()
            {
                let c_i = i64::try_from(component)
                    .map_err(|_| ClearinghouseFault::NegativeFeeComponent)?;
                ch.fee_counter_a = match ch.fee_counter_a.checked_sub(c_i) {
                    Some(v) => v,
                    None => {
                        diags.push("fee_cnt_a_sat");
                        ch.fee_counter_a.saturating_sub(c_i)
                    }
                };
            }
            for (slot, add) in dist.iter_mut().zip(q.distribution) {
                *slot = match slot.checked_add(add) {
                    Some(v) => v,
                    None => {
                        diags.push("dist_sat");
                        slot.saturating_add(add)
                    }
                };
            }
        } else {
            any_privileged = true;
            *net_fee_slot = 0;
        }

        // 0x448634a..0x448638c: lots i64 check and 0x4472010 call.
        let lots_i =
            i64::try_from(fill.lots).map_err(|_| ClearinghouseFault::LotsOutOfSignedRange)?;
        let delta = if side_idx == 0 { lots_i } else { -lots_i };

        // Inside 0x4472010:
        // 1) Oracle bounds check and +0x20 mark_px read (oracle.rs:433:18).
        let mark_px = ch.oracle_mark(fill.asset)?;

        // 2) Pre-trade cross margin floor (0x44720dd..0x4472175).
        let (pre_av, pre_req_cross_u64) = ch.cross_margin_totals(
            ch.accounts.get(&user),
            MarginRequirement::Initial,
            0,
            &mut diags,
        )?;
        let pre_req_cross = i64::try_from(pre_req_cross_u64)
            .map_err(|_| ClearinghouseFault::NegativeMarginUsed(pre_req_cross_u64 as i64))?;
        let pre_cross_avail = match pre_av.checked_sub(pre_req_cross) {
            Some(v) => v,
            None => {
                diags.push("floor_avail_sat");
                pre_av.saturating_sub(pre_req_cross)
            }
        }
        .max(0);
        let pre_cash = ch.accounts.get(&user).map_or(0, |a| a.cross_balance);
        let floor = match pre_cash.checked_sub(pre_cross_avail) {
            Some(v) => v,
            None => {
                diags.push("floor_sub_sat");
                pre_cash.saturating_sub(pre_cross_avail)
            }
        };

        // 3) Snapshot pre-trade position & pre-trade maintenance/initial-or-backstop available margin.
        let existed_before_trade = ch
            .accounts
            .get(&user)
            .is_some_and(|a| a.positions.contains_key(&fill.asset));
        let pos_before = ch.position_or_default(ch.accounts.get(&user), fill.asset)?;
        let prev_nonzero_trade = ch
            .accounts
            .get(&user)
            .map_or(0, PerpUserAccount::nonzero_position_count);
        let pre_maint = ch.available_margin(
            ch.accounts.get(&user),
            pos_before.is_isolated,
            fill.asset,
            MarginRequirement::Maintenance,
            &mut diags,
        )?;
        let inv_req = if pre_maint > 0 {
            MarginRequirement::Initial
        } else {
            MarginRequirement::Backstop
        };
        let pre_inv = ch.available_margin(
            ch.accounts.get(&user),
            pos_before.is_isolated,
            fill.asset,
            inv_req,
            &mut diags,
        )?;
        let old_szi = ch
            .accounts
            .get(&user)
            .and_then(|a| a.positions.get(&fill.asset))
            .map_or(0, |p| p.szi);

        // 4) Mark touched & execute 0x42040f0 -> 0x448bc30.
        ch.touched_users.insert(user);
        let mut updated_pos = pos_before;
        let new_cash = position_apply_trade(
            &mut updated_pos,
            fill.price,
            delta,
            pre_cash,
            floor,
            mark_px as u64,
            &mut diags,
        )?;

        {
            let acc = ch.accounts.entry(user).or_default();
            acc.cross_balance = new_cash;
            acc.positions.insert(fill.asset, updated_pos);
        }

        update_abs_size_and_exposure(
            ch,
            &user,
            fill.asset,
            old_szi,
            updated_pos.szi,
            &mut diags,
        )?;
        if !existed_before_trade {
            update_leverage_index_leverage(ch, &user, fill.asset, updated_pos.leverage)?;
        }

        // 5) Notional change & recent_oi (+0x380, Main DEX only, 0x4472574..0x447261f).
        let new_abs = updated_pos
            .szi
            .checked_abs()
            .ok_or(ClearinghouseFault::LotsOutOfSignedRange)?;
        let old_abs = old_szi
            .checked_abs()
            .ok_or(ClearinghouseFault::LotsOutOfSignedRange)?;
        let price_i =
            i64::try_from(fill.price).map_err(|_| ClearinghouseFault::NotionalChangeOverflow)?;
        let ntl_change = (new_abs - old_abs)
            .checked_mul(price_i)
            .ok_or(ClearinghouseFault::NotionalChangeOverflow)?;
        if ch.is_main_dex {
            let oi = ch.recent_oi.entry(fill.asset).or_default();
            *oi = match oi.checked_add(ntl_change) {
                Some(v) => v,
                None => {
                    diags.push("recent_oi_sat");
                    oi.saturating_add(ntl_change)
                }
            };
        }

        // 6) Post-trade margin invariant check (0x4472620..0x44727fc).
        let mut fee_adj = *net_fee_slot;
        if old_szi != 0 {
            let is_reducing = delta != 0 && (old_szi > 0) != (delta > 0);
            let is_flipped = updated_pos.szi != 0 && (old_szi > 0) != (updated_pos.szi > 0);
            if is_flipped {
                let ratio = if delta == 0 {
                    0.0
                } else {
                    (updated_pos.szi as f64) / (delta as f64)
                };
                fee_adj = finite_clamp_i64((fee_adj as f64) * ratio);
                if pos_before.is_isolated {
                    fee_adj = fee_adj.max(0);
                }
            } else if is_reducing {
                fee_adj = 0;
            }
        }
        let post_inv = ch.available_margin(
            ch.accounts.get(&user),
            pos_before.is_isolated,
            fill.asset,
            inv_req,
            &mut diags,
        )?;
        match post_inv.checked_add(100) {
            None => diags.push("post_inv_alert"),
            Some(v) if v >= pre_inv => {}
            Some(_) => {
                let with_fee = match post_inv.checked_add(fee_adj) {
                    Some(v) => v,
                    None => {
                        diags.push("post_inv_fee_sat");
                        post_inv.saturating_add(fee_adj)
                    }
                };
                match with_fee.checked_add(100) {
                    None => diags.push("post_inv_alert"),
                    Some(adj) if pre_maint > 0 && adj < 0 => {
                        let post_maint = ch.available_margin(
                            ch.accounts.get(&user),
                            pos_before.is_isolated,
                            fill.asset,
                            MarginRequirement::Maintenance,
                            &mut diags,
                        )?;
                        if post_maint > i64::MAX - 100 {
                            diags.push("post_inv_alert");
                        }
                    }
                    Some(_) => {}
                }
            }
        }

        // 7) Active users set update (0x44727fc..0x4472b0c).
        let post_nonzero_trade = ch
            .accounts
            .get(&user)
            .map_or(0, PerpUserAccount::nonzero_position_count);
        if prev_nonzero_trade == 0 && post_nonzero_trade != 0 {
            ch.active_users.insert(user);
        } else if prev_nonzero_trade != 0 && post_nonzero_trade == 0 {
            ch.active_users.remove(&user);
        }
    }

    // 0x4486524..0x4486573: zero-fee volume counter (+0x4e8).
    if !any_privileged {
        let sum = match dist[0].checked_add(dist[1]) {
            Some(v) => v,
            None => {
                diags.push("dist_sum_sat");
                dist[0].saturating_add(dist[1])
            }
        };
        if sum == 0 {
            ch.fee_counter_b = match ch.fee_counter_b.checked_add(fill.notional) {
                Some(v) => v,
                None => {
                    diags.push("fee_cnt_b_sat");
                    u64::MAX
                }
            };
        }
    }

    Ok(PerpTradeOutcome {
        net_fees,
        distribution: dist,
        diagnostics: diags,
    })
}

// ============================================================================
// Target 3: 0x3c0c8b0 (SpotClearinghouse::apply_trade) + 0x3c479c0 + 0x3d4e900
// ============================================================================

/// Spot pair metadata `(base_token, quote_token)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotPairMeta {
    pub base_token: usize,
    pub quote_token: usize,
}

/// Deployer fee share configuration on a spot token (`0x3d4e900`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotDeployerShare {
    pub recipient: Address,
    /// Fee share units where `rate = units / 100_000.0` (zeroed if `rate > 1.01` or `quote_halted`).
    pub units: u64,
}

/// Extended spot clearinghouse state for `#115` `0x3c0c8b0` (`SpotClearinghouse::apply_trade`).
#[derive(Clone, Debug, Default)]
pub struct SpotTradeState {
    pub clearinghouse: SpotClearinghouse,
    pub pairs: Vec<SpotPairMeta>,
    /// Tokens with quote-halted fee reduction / deployer-share zeroing (`meta + 0x2e8`).
    pub quote_halted: BTreeSet<usize>,
    /// Base tokens in fee class 2 (`0x3d4e450` returns `2`: skips fee quote & delta accumulator).
    pub fee_exempt_tokens: BTreeSet<usize>,
    /// Optional per-token deployer fee share (`0x3d4e900`).
    pub deployer_shares: BTreeMap<usize, SpotDeployerShare>,
    /// Credited `(user, token)` pairs recorded at `SpotClearinghouse + 0x590`.
    pub credited_tokens: BTreeSet<(Address, usize)>,
}

/// Inputs passed to per-side spot fee quote (`0x3c11de0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotFeeQuoteInput {
    pub spot_asset: usize,
    pub user: Address,
    pub side: TradeSide,
    pub is_taker: bool,
    pub quote_amount: u64,
    pub mode: u8,
    pub quote_halted: bool,
}

/// Fee quote result returned by `#115` `0x3c11de0` and consumed by `0x3d4e560` inside `0x3c0c8b0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpotFeeQuote {
    pub debit: u64,
    pub rebate: u64,
    pub referral: Option<u64>,
    pub builder: Option<u64>,
    pub trial: u64,
}

/// Spot fill inputs for `#115` `0x3c0c8b0` (`SpotClearinghouse::apply_trade`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotTradeFill {
    pub spot_asset: usize,
    pub price: u64,
    pub lots: u64,
    pub taker_side: TradeSide,
    /// `[Bid user, Ask user]`.
    pub users: [Address; 2],
    pub mode: u8,
}

/// Outcome of `#115` `0x3c0c8b0` (`SpotClearinghouse::apply_trade`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotTradeOutcome {
    /// `false` if pre-flight gross overflow or insufficient spend total triggered the early exit
    /// (zero balance or pool writes performed).
    pub settled: bool,
    /// Base then quote: `true` if fee pool experienced a net rebate deficit (`0x64766c0`).
    pub fee_deficits: [bool; 2],
    /// Diagnostics emitted (`hold_sub_sat`, `pool_sub_sat`, `pool_add_sat`, `deployer_add_sat`, `deployer_sub_sat`).
    pub diagnostics: Vec<&'static str>,
}

/// Reconstructs `#115` `0x3d4e900..0x3d4eb5e`: computes optional deployer fee share.
/// Preserves a present recipient even when the computed payment is `0`.
pub fn spot_deployer_payment(
    state: &SpotTradeState,
    token: usize,
    net: u64,
) -> Result<Option<(Address, u64)>, ClearinghouseFault> {
    if token >= state.clearinghouse.tokens.len() {
        return Err(ClearinghouseFault::SpotTokenOutOfBounds {
            token,
            len: state.clearinghouse.tokens.len(),
        });
    }
    let Some(&share) = state.deployer_shares.get(&token) else {
        return Ok(None);
    };
    let rate = if state.quote_halted.contains(&token) {
        if share.units != 0 {
            return Ok(Some((share.recipient, 0)));
        }
        0.0
    } else {
        (share.units as f64) / DEPLOYER_SHARE_DENOM
    };
    if rate > DEPLOYER_SHARE_MAX_RATE {
        return Ok(Some((share.recipient, 0)));
    }
    let payment = saturating_floor_u64(rate * (net as f64));
    Ok(Some((share.recipient, payment)))
}

/// Reconstructs `#115` `0x3c0c8b0..0x3c0daee` (`SpotClearinghouse::apply_trade`).
///
/// Spot settlement reads ZERO oracle rows; passing or mutating oracle tables has no effect.
pub fn apply_spot_trade<F>(
    state: &mut SpotTradeState,
    fill: &SpotTradeFill,
    mut fee_quote: F,
) -> Result<SpotTradeOutcome, ClearinghouseFault>
where
    F: FnMut(&SpotFeeQuoteInput) -> SpotFeeQuote,
{
    let mut diags = Vec::new();
    let pair = *state.pairs.get(fill.spot_asset).ok_or(
        ClearinghouseFault::SpotPairOutOfBounds {
            pair: fill.spot_asset,
            len: state.pairs.len(),
        },
    )?;
    let base_spec = state
        .clearinghouse
        .tokens
        .get(pair.base_token)
        .ok_or(ClearinghouseFault::SpotTokenOutOfBounds {
            token: pair.base_token,
            len: state.clearinghouse.tokens.len(),
        })?
        .clone();
    if pair.quote_token >= state.clearinghouse.tokens.len() {
        return Err(ClearinghouseFault::SpotTokenOutOfBounds {
            token: pair.quote_token,
            len: state.clearinghouse.tokens.len(),
        });
    }
    let scale = base_spec.wei_per_lot().map_err(|e| match e {
        SpotClearinghouseError::InvalidDecimals => ClearinghouseFault::SpotInvalidDecimals,
        _ => ClearinghouseFault::SpotInvalidDecimals,
    })?;

    // 0x3c0c926..0x3c0c95c: checked base_wei = scale * lots and quote_wei = price * lots.
    // Either overflow exits early with zero writes!
    let (Some(base_wei), Some(quote_wei)) =
        (scale.checked_mul(fill.lots), fill.price.checked_mul(fill.lots))
    else {
        return Ok(SpotTradeOutcome {
            settled: false,
            fee_deficits: [false, false],
            diagnostics: diags,
        });
    };

    // 0x3c0cc10..0x3c0cf69: pre-flight total sufficiency check for both Bid (quote) and Ask (base).
    let bid_quote_total = state
        .clearinghouse
        .user_balance(&fill.users[0], pair.quote_token)
        .total;
    let ask_base_total = state
        .clearinghouse
        .user_balance(&fill.users[1], pair.base_token)
        .total;
    if bid_quote_total < quote_wei || ask_base_total < base_wei {
        return Ok(SpotTradeOutcome {
            settled: false,
            fee_deficits: [false, false],
            diagnostics: diags,
        });
    }

    // 0x3c0d015..0x3c0d5f6: settle Bid (0) then Ask (1).
    let mut accum = SpotFillDeltaAccumulator::default();
    let base_halted = state.quote_halted.contains(&pair.base_token);
    let exempt = !base_halted && state.fee_exempt_tokens.contains(&pair.base_token);

    for side_idx in 0..2 {
        let side = if side_idx == 0 {
            TradeSide::Bid
        } else {
            TradeSide::Ask
        };
        let user = fill.users[side_idx];
        let (recv_token, recv_gross, spend_token, spend_gross) = if side_idx == 0 {
            (pair.base_token, base_wei, pair.quote_token, quote_wei)
        } else {
            (pair.quote_token, quote_wei, pair.base_token, base_wei)
        };

        let mut recv_net = recv_gross;
        let mut rebate_credit: Option<u64> = None;

        if !exempt {
            let q = fee_quote(&SpotFeeQuoteInput {
                spot_asset: fill.spot_asset,
                user,
                side,
                is_taker: side == fill.taker_side,
                quote_amount: quote_wei,
                mode: fill.mode,
                quote_halted: base_halted,
            });
            let out = accum
                .record_side_fill(&SpotSideFillInput {
                    is_ask: side.is_ask(),
                    credit_raw: q.debit,
                    debit_raw: q.rebate,
                    mul_scale: scale,
                    div_scale: fill.price,
                    referral_fee: q.referral,
                    builder_fee: q.builder,
                    trial_fee: q.trial,
                })
                .map_err(|_| ClearinghouseFault::SpotArithmeticOverflow)?;
            if out.credited {
                recv_net = recv_net
                    .checked_sub(out.credit_delta)
                    .ok_or(ClearinghouseFault::SpotBalanceUnderflow)?;
            }
            if out.debited {
                rebate_credit = Some(out.debit_delta);
            }
        }

        // 0x3c0d3f5..0x3c0d442: optional rebate credit to spent token.
        if let Some(rebate) = rebate_credit {
            state.credited_tokens.insert((user, spend_token));
            let bal = state
                .clearinghouse
                .user_states
                .entry(user)
                .or_default()
                .entry(spend_token)
                .or_default();
            bal.total = bal
                .total
                .checked_add(rebate)
                .ok_or(ClearinghouseFault::SpotArithmeticOverflow)?;
        }

        // 0x3c0d55b..0x3c0d5a4: credit received token.
        state.credited_tokens.insert((user, recv_token));
        {
            let bal = state
                .clearinghouse
                .user_states
                .entry(user)
                .or_default()
                .entry(recv_token)
                .or_default();
            bal.total = bal
                .total
                .checked_add(recv_net)
                .ok_or(ClearinghouseFault::SpotArithmeticOverflow)?;
        }

        // 0x3c0d5a5..0x3c0d5f6: debit spent token (checked total, saturating hold, entry_ntl untouched).
        {
            let bal = state
                .clearinghouse
                .user_states
                .entry(user)
                .or_default()
                .entry(spend_token)
                .or_default();
            bal.total = bal
                .total
                .checked_sub(spend_gross)
                .ok_or(ClearinghouseFault::SpotBalanceUnderflow)?;
            match bal.hold.checked_sub(spend_gross) {
                Some(h) => bal.hold = h,
                None => {
                    diags.push("hold_sub_sat");
                    bal.hold = 0;
                }
            }
        }
    }

    // 0x3c0d5f7..0x3c0d91f: fee pool & deployer share settlement for [base, quote].
    let mut fee_deficits = [false; 2];
    let legs = [
        (pair.base_token, accum.base_credit, accum.base_debit),
        (pair.quote_token, accum.quote_credit, accum.quote_debit),
    ];
    for (leg_idx, (token, incoming, outgoing)) in legs.into_iter().enumerate() {
        if let Some(mut net) = incoming.checked_sub(outgoing) {
            if let Some((recipient, payment)) = spot_deployer_payment(state, token, net)? {
                state.credited_tokens.insert((recipient, token));
                let bal = state
                    .clearinghouse
                    .user_states
                    .entry(recipient)
                    .or_default()
                    .entry(token)
                    .or_default();
                bal.total = match bal.total.checked_add(payment) {
                    Some(v) => v,
                    None => {
                        diags.push("deployer_add_sat");
                        u64::MAX
                    }
                };
                net = match net.checked_sub(payment) {
                    Some(v) => v,
                    None => {
                        diags.push("deployer_sub_sat");
                        0
                    }
                };
            }
            let pool = state
                .clearinghouse
                .token_fees_collected
                .entry(token)
                .or_default();
            *pool = match pool.checked_add(net) {
                Some(v) => v,
                None => {
                    diags.push("pool_add_sat");
                    u64::MAX
                }
            };
        } else {
            fee_deficits[leg_idx] = true;
            let deficit = outgoing - incoming;
            let pool = state
                .clearinghouse
                .token_fees_collected
                .entry(token)
                .or_default();
            *pool = match pool.checked_sub(deficit) {
                Some(v) => v,
                None => {
                    diags.push("pool_sub_sat");
                    0
                }
            };
        }
    }

    Ok(SpotTradeOutcome {
        settled: true,
        fee_deficits,
        diagnostics: diags,
    })
}
