//! Node #115 Portfolio Margin Simulation Seed & Residual Balance Engine
//! (`l1/src/exchange/simulate_portfolio_margin.rs`).
//!
//! Clean-room reconstruction of Linux x86-64 `hl-node` `#115` (`TARGET_SHA256`):
//! - `0x2c64870..0x2c6597a` (`4,362 B`): primary portfolio margin simulation engine
//! - `0x3f10c10..0x3f10ecf` (`703 B`, GOT `0x64e7e68`): perp-collateral & spot-available merge
//! - `0x2c619b0..0x2c61b23` (`371 B`): bole repay-then-supply pass
//! - `0x3f10ac0..0x3f10c10` (`336 B`, GOT `0x64e7e60`): bole operation result commit
//! - `0x2cfd720..0x2cfd91d` (`509 B`) + `0x236b1e0..0x236b4fb` (`795 B`): spot balance projection
//! - `0x4716cc0..0x4716d8d` (`205 B`) + `0x3d25c00..0x3d25c32` (`50 B`): spot user-state lookup
//! - `0x369a210..0x369a3c2` (`434 B`, GOT `0x64e6498`) + `0x3714110..0x3714141` (`49 B`):
//!   bole user-state lookup & default initialization

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::Address;

/// Primary `#115` FDE start VA (`[0x2c64870, 0x2c6597a)`, `4,362 B`).
pub const PORTFOLIO_MARGIN_SIM_VA: u64 = 0x02c6_4870;
/// `#115` perp-collateral & spot-available merge FDE start VA (`[0x3f10c10, 0x3f10ecf)`, `703 B`).
pub const MERGE_COLLATERAL_AND_SPOT_VA: u64 = 0x03f1_0c10;
/// `#115` bole repay-then-supply FDE start VA (`[0x2c619b0, 0x2c61b23)`, `371 B`).
pub const REPAY_THEN_SUPPLY_VA: u64 = 0x02c6_19b0;
/// `#115` bole operation result apply FDE start VA (`[0x3f10ac0, 0x3f10c10)`, `336 B`).
pub const APPLY_BOLE_RESULT_VA: u64 = 0x03f1_0ac0;
/// `#115` spot balance collector FDE start VA (`[0x2cfd720, 0x2cfd91d)`, `509 B`).
pub const COLLECT_SPOT_AVAILABLE_VA: u64 = 0x02cf_d720;

/// Accepted `u16` result tag at `[rsp+0x2f0]` in tagged seed mode (`0x2c64ad6`).
pub const TAGGED_SEED_OK_TAG: u16 = 0x01a2;
/// Unsigned scale factor converting perp collateral units to spot wei (`0x64` = 100).
pub const PERP_TO_SPOT_WEI_SCALE: u64 = 100;
/// Largest `u64` quantity whose unsigned product by [`PERP_TO_SPOT_WEI_SCALE`] fits in `u64`.
pub const MAX_SCALABLE_PERP_QTY: u64 = u64::MAX / PERP_TO_SPOT_WEI_SCALE;
/// Raw mode code passed as 3rd argument (`edx`) to `0x447c3b0` in direct seed mode (`0x2c64954`).
pub const DIRECT_PROVIDER_RAW_CODE: u32 = 4;
/// Raw mode code passed as 5th argument (`r8d`) to `0x2a83ae0` in tagged seed mode (`0x2c64ab3`).
pub const TAGGED_PROVIDER_RAW_CODE: u32 = 2;
/// Offset from `state` to the borrowed bole reserves pointer stored at `out+0x78` (`0x2c64c8a`).
pub const BOLE_RESERVES_PTR_OFFSET: u64 = 0x6c8;
/// Default middle tail qword written by `0x3714110` for an absent bole user state (`+0x28`).
pub const DEFAULT_BOLE_USER_TAIL_WORD1: u64 = 0x00f6_401a;

/// Perp seed acquisition mode selected by incoming `cl` (`[rsp+0x14]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedMode {
    /// `cl == 0`: direct withdrawable query via slot `0x64e7178 -> 0x447c3b0` (raw code `4`).
    Direct,
    /// `cl != 0`: tagged abstraction query via `0x2a83ae0` (raw code `2`, accepts tag `0x01a2`).
    Tagged,
}

/// One clearinghouse / perp DEX entry in `state+0x1338` (stride `0x510`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpDexSeedEntry {
    /// Per-DEX key A (`entry + 0x50`).
    pub dex_id: u64,
    /// Collateral token key B (`entry + 0x58`).
    pub collateral_token: u64,
    /// Byte flag (`entry + 0x509`) passed as 4th arg (`ecx`) to `0x447c3b0` in direct mode.
    pub provider_flag: u8,
}

/// Result returned by `0x2a83ae0` in tagged seed mode (`112 B` output buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaggedSeedResult {
    /// Tag equals `0x01a2`; signed value read from result `+0x18` (`rsp+0x308`).
    Accepted {
        /// Signed provider value to accumulate and insert.
        value: i64,
    },
    /// Tag does not equal `0x01a2`; 112-byte record is copied to `0x2c94f00` and skipped.
    Rejected {
        /// Observed `u16` tag at result `+0x00`.
        tag: u16,
    },
}

/// One spot balance entry from `SpotUserState.balances` (stride `0x20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotBalanceEntry {
    /// Spot token identifier (`+0x00`).
    pub token: u64,
    /// Total spot wei balance (`+0x08`).
    pub total: u64,
    /// Held spot wei balance (`+0x10`).
    pub hold: u64,
    /// Entry notional word (`+0x18`, unread by projection).
    pub entry_ntl: u64,
}

/// Snapshot of the 56-byte `BoleUserState` (`+0x00..+0x20` token map, `+0x20..+0x38` tail words).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoleUserStateSnapshot {
    /// Map of `token -> 32-byte payload` (`[u64; 4]`; total element stride `40 B` in `#115`).
    pub entries: BTreeMap<u64, [u64; 4]>,
    /// Trailing 24 bytes copied verbatim at `+0x20`, `+0x28`, `+0x30`.
    pub tail_words: [u64; 3],
    /// Models the `#115` `BTreeMap` invariant violation (`len != 0 && root == 0`) that panics at
    /// `0x2c658b1` (`library/alloc/src/collections/btree/map.rs:306:46`).
    pub corrupt_btree_null_root: bool,
}

impl Default for BoleUserStateSnapshot {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            tail_words: [0, DEFAULT_BOLE_USER_TAIL_WORD1, 0],
            corrupt_btree_null_root: false,
        }
    }
}

/// Bole simulation operation tag written to `[req + 0x00]` for `0x2c62820`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum BoleOpKind {
    /// Tag `0`: max borrow during bole-backed residual deficit resolution (`0x2c6541e`).
    Borrow = 0,
    /// Tag `1`: supply remaining surplus in `0x2c619b0` (`0x2c61a95`).
    Supply = 1,
    /// Tag `2`: repay debt from surplus in `0x2c619b0` (`0x2c619f1`).
    Repay = 2,
    /// Tag `3`: max withdraw during bole-backed residual deficit resolution (`0x2c65264`).
    Withdraw = 3,
}

/// Request passed to `0x2c62820` (`simulate_bole_operation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoleOpRequest {
    /// Operation tag (`0..=3`).
    pub op: BoleOpKind,
    /// Requested wei amount (`Some(wei)` for `Supply`/`Repay`, `None` for max `Borrow`/`Withdraw`).
    pub amount: Option<u64>,
    /// Token identifier (`[req + 0x20]`).
    pub token: u64,
    /// 20-byte account address (`[req + 0x28..+0x3c]`).
    pub user: Address,
    /// Incoming `cl` mode byte forwarded at `[req + 0x3c]`.
    pub mode_flag: u8,
}

/// Outcome returned in the 248-byte (`0xf8`) output buffer of `0x2c62820`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoleOpOutcome {
    /// `res.tag == 3`: operation failed/rejected; leaves bole state untouched.
    Error,
    /// `res.tag == 2`: operation was a no-op (`0` wei moved); leaves bole state untouched.
    Noop,
    /// `res.tag` in `0 | 1`: operation committed new `sim_bole_user`, inserted a `176 B` reserve
    /// snapshot (`[u64; 22]`) under `reserve_token`, and moved `amount` wei.
    Applied {
        /// Replacement 56-byte `BoleUserState` (`res[+0xb0..+0xe8]`).
        new_user_state: BoleUserStateSnapshot,
        /// Reserve token key (`res[+0xe8]`).
        reserve_token: u64,
        /// 176-byte reserve snapshot (`res[+0x00..+0xb0]`).
        reserve_words: Box<[u64; 22]>,
        /// Amount wei moved (`res[+0xf0]`).
        amount: u64,
    },
}

/// Diagnostic saturation event logged via GOT slot `0x64e4ea8 -> 0x4524e40`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SatLogKind {
    /// `0x6432f70` (`l1/src/qtys/mod.rs:834:1`): signed `i64` addition saturation in seed loop.
    SignedAddOverflow,
    /// `0x6487460` (`l1/src/qtys/mod.rs:835:1`): unsigned `u64` addition saturation.
    UnsignedAddOverflow,
    /// `0x6487478` (`l1/src/qtys/impl_wei.rs:6:1`): unsigned `u64` wei subtraction underflow clamp.
    WeiSubUnderflow,
}

/// Source-location record passed to map insertion helpers inside `0x2c64870`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertLocation {
    /// `0x644d900` (`simulate_portfolio_margin.rs:66:33`): per-DEX seed map insert.
    SeedPerEntry,
    /// `0x644d918` (`simulate_portfolio_margin.rs:110:49`): `r9b == 0` surplus write.
    DirectResidualSurplus,
    /// `0x644d930` (`simulate_portfolio_margin.rs:113:30`): `r9b == 0` shortfall write.
    DirectResidualShortfall,
    /// `0x644d948` (`simulate_portfolio_margin.rs:127:53`): `r9b != 0` surplus write.
    BoleResidualSurplus,
    /// `0x644d960` (`simulate_portfolio_margin.rs:130:48`): `r9b != 0` shortfall write.
    BoleResidualShortfall,
}

/// Trap returned when `#115` `0x2c64870` hits an explicit panic site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortfolioMarginSimError {
    /// `0x2c658b1` (`library/alloc/src/collections/btree/map.rs:306:46`, handler `0x1680c10`):
    /// non-empty `BTreeMap` in `BoleUserState` with null root pointer.
    BTreeMapNullRootPanic,
}

/// Provider boundary supplying the external `Exchange` lookups and bole simulation hooks.
pub trait PortfolioMarginSimProvider {
    /// Direct mode (`cl == 0`) provider (`0x64e7178 -> 0x447c3b0`, raw code `4`).
    fn direct_seed_value(
        &mut self,
        dex_index: usize,
        entry: PerpDexSeedEntry,
        user: Address,
        raw_code: u32,
    ) -> i64;

    /// Tagged mode (`cl != 0`) provider (`0x2a83ae0`, raw code `2`).
    fn tagged_seed_value(
        &mut self,
        dex_index: usize,
        entry: PerpDexSeedEntry,
        user: Address,
        raw_code: u32,
    ) -> TaggedSeedResult;

    /// Bole simulation operation (`0x2c62820`), called only when `enable_bole_simulation` is true.
    fn simulate_bole_op(
        &mut self,
        req: BoleOpRequest,
        sim_bole_user: &BoleUserStateSnapshot,
        sim_reserve_overrides: &BTreeMap<u64, [u64; 22]>,
    ) -> BoleOpOutcome;
}

/// Input bundle for [`simulate_portfolio_margin`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortfolioMarginSimInput {
    /// Target 20-byte user address (`rdx`).
    pub user: Address,
    /// Seed mode byte (`cl`, `0` = direct, nonzero = tagged).
    pub mode_flag: u8,
    /// Spot balance projection flag (`r8b`: `true` keeps `total`, `false` subtracts `hold`).
    pub include_hold: bool,
    /// Whether bole pre-repay/supply & deficit withdraw/borrow simulation is enabled (`r9b != 0`).
    pub enable_bole_simulation: bool,
    /// Ordered clearinghouse entries at `state+0x1338..` (`len = state+0x1340`).
    pub perp_dexs: Vec<PerpDexSeedEntry>,
    /// Optional `BoleUserState` looked up via `0x369a210(state+0x670, user)`; `None` uses default
    /// `0x3714110` (`entries: empty`, `tail_words: [0, 0x00f6_401a, 0]`).
    pub bole_user_state: Option<BoleUserStateSnapshot>,
    /// Optional `SpotUserState.balances` looked up via `0x4716cc0(state+0x3f0, user)`; `None` uses
    /// empty default `0x3d25c00`.
    pub spot_balances: Option<Vec<SpotBalanceEntry>>,
}

/// Full observable output of `#115` `0x2c64870` (`192 B` sret struct plus diagnostic traces).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortfolioMarginSimOutput {
    /// `out+0x00..+0x20`: per-DEX seed map (`dex_id -> raw provider i64`).
    pub per_dex_balances: BTreeMap<u64, i64>,
    /// `out+0x20..+0x58`: cloned/updated 56-byte `BoleUserState`.
    pub sim_bole_user: BoleUserStateSnapshot,
    /// `out+0x58..+0x78`: simulated bole reserve overrides (`token -> 176 B reserve`).
    pub sim_reserve_overrides: BTreeMap<u64, [u64; 22]>,
    /// `out+0x78..+0x80`: borrowed pointer offset (`0x6c8`, i.e., `state + 0x6c8`).
    pub bole_reserves_ptr_offset: u64,
    /// `out+0x80..+0xa0`: residual spot available / surplus map (`token -> wei`).
    pub spot_available: BTreeMap<u64, u64>,
    /// `out+0xa0..+0xc0`: residual shortfall map (`token -> wei`).
    pub shortfalls: BTreeMap<u64, u64>,
    /// Ordered sequence of `0x4524e40` saturation diagnostic events.
    pub sat_logs: Vec<SatLogKind>,
    /// Ordered sequence of rejected `0x2a83ae0` tags cleaned up via `0x2c94f00`.
    pub rejected_tagged_drops: Vec<u16>,
    /// Ordered sequence of `0x2c62820` bole operation requests (`(op, token, amount)`).
    pub bole_op_trace: Vec<(BoleOpKind, u64, Option<u64>)>,
    /// Ordered sequence of Location-tagged map writes (`(location, key, raw_u64_bits)`).
    pub insert_locations: Vec<(InsertLocation, u64, u64)>,
}

/// Signed `i64` saturating addition matching `#115` `0x2c64990..0x2c649f5` and
/// `0x2c64b1c..0x2c64b7a`.
#[inline]
pub fn signed_sat_add(lhs: i64, rhs: i64, sat_logs: &mut Vec<SatLogKind>) -> i64 {
    match lhs.checked_add(rhs) {
        Some(sum) => sum,
        None => {
            sat_logs.push(SatLogKind::SignedAddOverflow);
            lhs.saturating_add(rhs)
        }
    }
}

/// Unsigned `u64` saturating addition matching `#115` `0x3f10df6..0x3f10e2a`,
/// `0x2c653f1..0x2c65627`, and `0x2c655b1..0x2c65649`.
#[inline]
pub fn unsigned_sat_add(lhs: u64, rhs: u64, sat_logs: &mut Vec<SatLogKind>) -> u64 {
    match lhs.checked_add(rhs) {
        Some(sum) => sum,
        None => {
            sat_logs.push(SatLogKind::UnsignedAddOverflow);
            u64::MAX
        }
    }
}

/// Unsigned `u64` wei subtraction with underflow clamp matching `#115` `0x236b273..0x236b28e`,
/// `0x236b44d..0x236b465`, and `0x2c61a5b..0x2c61b04`.
#[inline]
pub fn wei_sat_sub(lhs: u64, rhs: u64, sat_logs: &mut Vec<SatLogKind>) -> u64 {
    match lhs.checked_sub(rhs) {
        Some(diff) => diff,
        None => {
            sat_logs.push(SatLogKind::WeiSubUnderflow);
            0
        }
    }
}

/// Reconstructs `#115` `0x2cfd720` + `0x236b1e0`: project spot user balances into a deduplicated
/// `Map<Token, u64>` (last duplicate key wins), honoring `include_hold`.
pub fn collect_spot_available(
    spot_balances: Option<&[SpotBalanceEntry]>,
    include_hold: bool,
    sat_logs: &mut Vec<SatLogKind>,
) -> BTreeMap<u64, u64> {
    let Some(entries) = spot_balances else {
        return BTreeMap::new();
    };
    let mut map = BTreeMap::new();
    for entry in entries {
        let avail = if include_hold {
            entry.total
        } else {
            wei_sat_sub(entry.total, entry.hold, sat_logs)
        };
        // 0x2cfd821..0x2cfd87f deduplicates sorted keys keeping the last value.
        map.insert(entry.token, avail);
    }
    map
}

/// Reconstructs `#115` `0x3f10c10`: merge grouped perp collateral totals (`i64`) with projected
/// spot available wei (`u64`), returning `(neg_collateral, spot_available)`.
///
/// Exact `#115` edge semantics:
/// - `signed_amt == 0`: skipped.
/// - `signed_amt < 0`: negated with `i64::MIN` clamping to `i64::MAX as u64` (`0x3f10d30..0x3f10d43`).
/// - `signed_amt > 0`: multiplied by `100` (`mul r15`); skipped on `u64` overflow (`jo`), else
///   added to `spot_available[token]` via unsigned saturating add (`qtys/mod.rs:835:1`).
pub fn merge_perp_collateral_and_spot(
    collateral_totals: &BTreeMap<u64, i64>,
    mut spot_available: BTreeMap<u64, u64>,
    sat_logs: &mut Vec<SatLogKind>,
) -> (BTreeMap<u64, u64>, BTreeMap<u64, u64>) {
    let mut neg_collateral = BTreeMap::new();
    for (&token, &signed_amt) in collateral_totals {
        if signed_amt == 0 {
            continue;
        }
        if signed_amt < 0 {
            // 0x3f10d30..0x3f10d43: neg rdx; cmp rsi, i64::MIN; cmove rdx, i64::MAX
            let abs_val = if signed_amt == i64::MIN {
                i64::MAX as u64
            } else {
                signed_amt.wrapping_neg() as u64
            };
            neg_collateral.insert(token, abs_val);
        } else {
            let Some(scaled) = (signed_amt as u64).checked_mul(PERP_TO_SPOT_WEI_SCALE) else {
                continue;
            };
            let slot = spot_available.entry(token).or_insert(0);
            *slot = unsigned_sat_add(*slot, scaled, sat_logs);
        }
    }
    (neg_collateral, spot_available)
}

/// Reconstructs `#115` `0x3f10ac0`: commit a non-error bole operation outcome into
/// `(sim_bole_user, sim_reserve_overrides)` and return the wei amount moved (`0` on `Noop`).
fn apply_bole_outcome(
    outcome: BoleOpOutcome,
    sim_bole_user: &mut BoleUserStateSnapshot,
    sim_reserve_overrides: &mut BTreeMap<u64, [u64; 22]>,
) -> Option<u64> {
    match outcome {
        BoleOpOutcome::Error => None,
        BoleOpOutcome::Noop => Some(0),
        BoleOpOutcome::Applied {
            new_user_state,
            reserve_token,
            reserve_words,
            amount,
        } => {
            *sim_bole_user = new_user_state;
            sim_reserve_overrides.insert(reserve_token, *reserve_words);
            Some(amount)
        }
    }
}

/// Reconstructs `#115` `0x2c619b0`: try `Repay` (`tag = 2`), then if `remaining > 0` try `Supply`
/// (`tag = 1`), returning the unconsumed wei balance.
#[allow(clippy::too_many_arguments)]
fn simulate_repay_then_supply<P: PortfolioMarginSimProvider>(
    provider: &mut P,
    user: Address,
    token: u64,
    amount: u64,
    mode_flag: u8,
    sim_bole_user: &mut BoleUserStateSnapshot,
    sim_reserve_overrides: &mut BTreeMap<u64, [u64; 22]>,
    sat_logs: &mut Vec<SatLogKind>,
    bole_op_trace: &mut Vec<(BoleOpKind, u64, Option<u64>)>,
) -> u64 {
    let repay_req = BoleOpRequest {
        op: BoleOpKind::Repay,
        amount: Some(amount),
        token,
        user,
        mode_flag,
    };
    bole_op_trace.push((BoleOpKind::Repay, token, Some(amount)));
    let repay_out = provider.simulate_bole_op(repay_req, sim_bole_user, sim_reserve_overrides);
    let Some(repaid) = apply_bole_outcome(repay_out, sim_bole_user, sim_reserve_overrides) else {
        return amount;
    };
    if amount < repaid {
        sat_logs.push(SatLogKind::WeiSubUnderflow);
        return 0;
    }
    let remaining = amount - repaid;
    if remaining == 0 {
        return 0;
    }

    let supply_req = BoleOpRequest {
        op: BoleOpKind::Supply,
        amount: Some(remaining),
        token,
        user,
        mode_flag,
    };
    bole_op_trace.push((BoleOpKind::Supply, token, Some(remaining)));
    let supply_out = provider.simulate_bole_op(supply_req, sim_bole_user, sim_reserve_overrides);
    let Some(supplied) = apply_bole_outcome(supply_out, sim_bole_user, sim_reserve_overrides)
    else {
        return remaining;
    };
    wei_sat_sub(remaining, supplied, sat_logs)
}

/// Full clean-room reconstruction of `#115` `0x2c64870..0x2c6597a`
/// (`l1/src/exchange/simulate_portfolio_margin.rs`).
pub fn simulate_portfolio_margin<P: PortfolioMarginSimProvider>(
    input: &PortfolioMarginSimInput,
    provider: &mut P,
) -> Result<PortfolioMarginSimOutput, PortfolioMarginSimError> {
    let mut per_dex_balances = BTreeMap::new();
    let mut collateral_totals: BTreeMap<u64, i64> = BTreeMap::new();
    let mut sat_logs = Vec::new();
    let mut rejected_tagged_drops = Vec::new();
    let mut bole_op_trace = Vec::new();
    let mut insert_locations = Vec::new();

    // Stage 1 (0x2c648e4..0x2c64b7c): perp DEX seed loop (direct vs tagged mode).
    let mode = if input.mode_flag == 0 {
        SeedMode::Direct
    } else {
        SeedMode::Tagged
    };
    for (idx, &entry) in input.perp_dexs.iter().enumerate() {
        let val = match mode {
            SeedMode::Direct => {
                provider.direct_seed_value(idx, entry, input.user, DIRECT_PROVIDER_RAW_CODE)
            }
            SeedMode::Tagged => {
                match provider.tagged_seed_value(idx, entry, input.user, TAGGED_PROVIDER_RAW_CODE) {
                    TaggedSeedResult::Accepted { value } => value,
                    TaggedSeedResult::Rejected { tag } => {
                        rejected_tagged_drops.push(tag);
                        continue;
                    }
                }
            }
        };
        let group_slot = collateral_totals.entry(entry.collateral_token).or_insert(0);
        *group_slot = signed_sat_add(*group_slot, val, &mut sat_logs);
        per_dex_balances.insert(entry.dex_id, val);
        insert_locations.push((InsertLocation::SeedPerEntry, entry.dex_id, val as u64));
    }

    // Stage 2 (0x2c64b7c..0x2c64cbc): lookup & clone BoleUserState (56 B) + init context.
    let mut sim_bole_user = match &input.bole_user_state {
        Some(st) => {
            if st.corrupt_btree_null_root {
                return Err(PortfolioMarginSimError::BTreeMapNullRootPanic);
            }
            st.clone()
        }
        None => BoleUserStateSnapshot::default(),
    };
    let mut sim_reserve_overrides: BTreeMap<u64, [u64; 22]> = BTreeMap::new();

    // Stage 3 (0x2c64cbc..0x2c64e06): lookup SpotUserState & project available spot balances.
    let spot_projected = collect_spot_available(
        input.spot_balances.as_deref(),
        input.include_hold,
        &mut sat_logs,
    );

    // Stage 4 (0x2c64e06..0x2c64e86): merge perp collateral totals & spot available (0x3f10c10).
    let (neg_collateral, mut spot_available) =
        merge_perp_collateral_and_spot(&collateral_totals, spot_projected, &mut sat_logs);

    // Stage 5 (0x2c64e8f..0x2c64fd8): when r9b != 0, repay-then-supply existing spot balances.
    if input.enable_bole_simulation {
        for (&token, avail) in spot_available.iter_mut() {
            *avail = simulate_repay_then_supply(
                provider,
                input.user,
                token,
                *avail,
                input.mode_flag,
                &mut sim_bole_user,
                &mut sim_reserve_overrides,
                &mut sat_logs,
                &mut bole_op_trace,
            );
        }
    }

    // Stage 6 (0x2c64fd8..0x2c65768): residual deficit split (r9b == 0 vs r9b != 0).
    let mut shortfalls = BTreeMap::new();
    if !input.enable_bole_simulation {
        // 0x2c6565d..0x2c65768: direct residual split.
        for (&token, &neg_q) in &neg_collateral {
            let Some(scaled) = neg_q.checked_mul(PERP_TO_SPOT_WEI_SCALE) else {
                continue;
            };
            let have = spot_available.remove(&token).unwrap_or(0);
            if have >= scaled {
                let surplus = have - scaled;
                spot_available.insert(token, surplus);
                insert_locations.push((InsertLocation::DirectResidualSurplus, token, surplus));
            } else {
                let shortfall = scaled - have;
                shortfalls.insert(token, shortfall);
                insert_locations.push((InsertLocation::DirectResidualShortfall, token, shortfall));
            }
        }
    } else {
        // 0x2c650f6..0x2c6565d: bole-backed residual resolution (Withdraw + Borrow + Repay/Supply).
        for (&token, &neg_q) in &neg_collateral {
            let Some(scaled) = neg_q.checked_mul(PERP_TO_SPOT_WEI_SCALE) else {
                continue;
            };
            let have = spot_available.remove(&token).unwrap_or(0);

            let withdraw_req = BoleOpRequest {
                op: BoleOpKind::Withdraw,
                amount: None,
                token,
                user: input.user,
                mode_flag: input.mode_flag,
            };
            bole_op_trace.push((BoleOpKind::Withdraw, token, None));
            let withdraw_out =
                provider.simulate_bole_op(withdraw_req, &sim_bole_user, &sim_reserve_overrides);
            let Some(withdrawn) =
                apply_bole_outcome(withdraw_out, &mut sim_bole_user, &mut sim_reserve_overrides)
            else {
                shortfalls.insert(token, scaled);
                insert_locations.push((InsertLocation::BoleResidualShortfall, token, scaled));
                continue;
            };
            let avail_after_withdraw = unsigned_sat_add(withdrawn, have, &mut sat_logs);

            let borrow_req = BoleOpRequest {
                op: BoleOpKind::Borrow,
                amount: None,
                token,
                user: input.user,
                mode_flag: input.mode_flag,
            };
            bole_op_trace.push((BoleOpKind::Borrow, token, None));
            let borrow_out =
                provider.simulate_bole_op(borrow_req, &sim_bole_user, &sim_reserve_overrides);
            let Some(borrowed) =
                apply_bole_outcome(borrow_out, &mut sim_bole_user, &mut sim_reserve_overrides)
            else {
                shortfalls.insert(token, scaled);
                insert_locations.push((InsertLocation::BoleResidualShortfall, token, scaled));
                continue;
            };
            let total_avail = unsigned_sat_add(borrowed, avail_after_withdraw, &mut sat_logs);

            if total_avail < scaled {
                let shortfall = scaled - total_avail;
                shortfalls.insert(token, shortfall);
                insert_locations.push((InsertLocation::BoleResidualShortfall, token, shortfall));
            } else {
                let excess = total_avail - scaled;
                let leftover = simulate_repay_then_supply(
                    provider,
                    input.user,
                    token,
                    excess,
                    input.mode_flag,
                    &mut sim_bole_user,
                    &mut sim_reserve_overrides,
                    &mut sat_logs,
                    &mut bole_op_trace,
                );
                spot_available.insert(token, leftover);
                insert_locations.push((InsertLocation::BoleResidualSurplus, token, leftover));
            }
        }
    }

    Ok(PortfolioMarginSimOutput {
        per_dex_balances,
        sim_bole_user,
        sim_reserve_overrides,
        bole_reserves_ptr_offset: BOLE_RESERVES_PTR_OFFSET,
        spot_available,
        shortfalls,
        sat_logs,
        rejected_tagged_drops,
        bole_op_trace,
        insert_locations,
    })
}
