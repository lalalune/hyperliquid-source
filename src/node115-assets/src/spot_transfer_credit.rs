//! Reconstructed `#115` Spot Token Transfer Credit Execution Body (`0x2c01920..0x2c02dc9`).
//!
//! Binary-grounded reconstruction for Linux x86-64 node `#115`
//! (`artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Covers the sole direct `.text` callee `0x2c01920` (called from `0x2bfd360` at `0x2bfe736`)
//! together with its native `#115` settlement helpers:
//! - `0x2c01920` (`5,289 B`, `1,088` insns): spot transfer credit, activation-fee sizing,
//!   pending-balance escrow fallback, system `[0xee; 20]` IOC USDC conversion, burn fallback,
//!   surplus ledger event, and direct activation-fee burn.
//! - `0x2bfd0c0`: inter-user spot balance transfer and record accrual.
//! - `0x2c01570`: release of pending balances escrowed for an unactivated destination.
//! - `0x2c03090`: `AccountActivationGas` ledger event and `f64` fee return.
//! - `0x3c49360`, `0x4217e60`, `0x434f790`, `0x434f580`, `0x434f660`: spot decimal scaling.
//! - `0x2891cb0`, `0x2892150`, `0x3d1a200`, `0x63efe40`: slippage limit price & tick rounding.
//! - `0x3bf4b00`, `0x3bfa910`, `0x3bfac10`, `0x420bdc0`, `0x3bfc100`, `0x3bfa340`, `0x2a8a8e0`:
//!   spot balance hold/credit/debit, pending escrow + rate limiter, burns, and record accrual.
//! - `0x3bf61d0`, `0x3c11570`, `0x421b2e0`, `0x421dc00`: spot mark-price lookup, token display
//!   name, and synthetic transaction hash (`chain_mode < 2`).
//!
//! Type, field, and helper names describe observed `#115` behavior; upstream private source
//! identifiers are not claimed.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::qtys::{DECIMAL_DIVISORS, OverflowKind};

/// 20-byte L1 user address.
pub type SpotAddress = [u8; 20];

/// System conversion / dust account `[0xee; 20]` (`0x450f10` + `0xeeeeeeee`).
pub const SYSTEM_CONVERSION_USER: SpotAddress = [0xee; 20];

/// Burn fallback address `0x000000000000000000000000000000000000dead` (`0x60e2a0`, `0x458420`).
pub const BURN_ADDRESS: SpotAddress = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad,
];

/// Maximum raw 6-decimal USDC activation fee permitted before `imul $0x64` (`0x2c01af3`, `0x2c02244`).
pub const MAX_ACTIVATION_FEE_USDC_NTL: u64 = 0x0006_8db8_bac7_10cb;

/// Strict upper bound on `Ntl` raw values returned by `0x434f790` (`u64::MAX / 100`, `0x434f832`).
pub const MAX_NTL_RAW: u64 = 0x028f_5c28_f5c2_8f5c;

/// Notional cap (`10^16`) applied to non-PURR, non-HYPE tokens (`0x2c02625`, `0x2bfd249`, `0x2c017fb`).
pub const NON_PURR_HYPE_NOTIONAL_CAP: u64 = 0x0023_86f2_6fc1_0000;

/// Slippage fraction (`0.1`, `.rodata 0x4593e0`) used for `[0xee; 20]` IOC market sell orders.
pub const CONVERSION_SLIPPAGE: f64 = 0.1;

/// Fixed tick size (`1_000`) returned by `0x3d1a200` for tokens in the fixed-tick map.
pub const FIXED_TICK_OVERRIDE: u64 = 1_000;

/// Hardcoded token index for `PURR` exempt from the `10^16` notional cap (`0x2c01fa5`).
pub const PURR_TOKEN_ID: u64 = 1;

/// Truncating signed divisor (`10_000`) in `0x2a8a8e0` record accrual.
pub const RECORD_ACCRUAL_DIVISOR: i64 = 10_000;

/// Ledger-update discriminant for `SpotTransfer` surplus refund (`0x2c029ad..0x2c029b7`).
pub const EVENT_TAG_SPOT_TRANSFER_SURPLUS: u64 = 0x8000_0000_0000_000f;

/// Ledger-update discriminant for `AccountActivationGas` (`0x2c031cf`).
pub const EVENT_TAG_ACCOUNT_ACTIVATION_GAS: u64 = 0x8000_0000_0000_0012;

/// Packed 12-byte `chrono::NaiveDateTime`-compatible timestamp layout (`exchange + 0x60..0x6c`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawTime {
    pub packed_date: u32,
    pub secs: u32,
    pub nanos: u32,
}

impl RawTime {
    /// Convert packed timestamp to non-negative epoch milliseconds, matching `0x420bdc0`.
    pub fn to_epoch_millis(self) -> u64 {
        let date = self.packed_date as i32;
        let year = date >> 13;
        let mut y = year.wrapping_sub(1);
        let mut shift_days: i32 = 0;
        if year <= 0 {
            let k = (((1i64 - i64::from(year)) / 400) + 1) as i32;
            y = y.wrapping_add(k.wrapping_mul(400));
            shift_days = k.wrapping_mul(-146_097);
        }
        let ordinal = ((self.packed_date >> 4) & 0x1ff) as i32;
        let y_div_100 = y / 100;
        let days = ordinal
            .wrapping_add(shift_days)
            .wrapping_add(y.wrapping_mul(1461) >> 2)
            .wrapping_sub(y_div_100)
            .wrapping_add(y_div_100 >> 2)
            .wrapping_sub(719_163);
        let total_secs = i64::from(days)
            .wrapping_mul(86_400)
            .wrapping_add(i64::from(self.secs));
        let millis_part = i64::from(self.nanos / 1_000_000);
        let ms = total_secs.wrapping_mul(1_000).wrapping_add(millis_part);
        if ms > 0 { ms as u64 } else { 0 }
    }
}

/// Token metadata row (`0x158` bytes at `exchange + 0xb0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotTokenConfig {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub spot_pairs: Vec<u64>,
}

/// Spot pair metadata row (`0x20` bytes at `exchange + 0x98`) plus orderbook mid price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotPairConfig {
    pub base_token: u64,
    pub quote_token: u64,
    pub mid_px: u64,
}

/// Per-user per-token spot balance triple `(total, hold, entry_ntl)` (`24` bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpotBalanceRow {
    pub total: u64,
    pub hold: u64,
    pub entry_ntl: u64,
}

/// Per-user accounting record (`0x60`-byte entry in `exchange + 0x968`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserRecordRow {
    pub val_a: i64,
    pub val_b: i64,
    pub mark: bool,
}

/// Sliding-bucket rate limiter guarding new pending-balance users (`exchange + 0x630..0x670`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingRateLimiter {
    pub count: u64,
    pub last_time: RawTime,
    pub period_ms: u64,
    pub max_count: u64,
}

impl PendingRateLimiter {
    /// Check and advance rate limiter for `time` (`0x420bdc0`).
    pub fn allow(&mut self, time: RawTime) -> bool {
        if self.period_ms == 0 {
            return true;
        }
        let last_bucket = self.last_time.to_epoch_millis() / self.period_ms;
        let cur_bucket = time.to_epoch_millis() / self.period_ms;
        let next_count = if last_bucket < cur_bucket {
            1
        } else {
            self.count.saturating_add(1)
        };
        self.count = next_count;
        self.last_time = time;
        next_count <= self.max_count
    }
}

/// Exact arguments struct passed in `%rdx` to `0x2c01920`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpotTransferCreditRequest {
    /// `+0x00`: transfer kind (`3` = `SpotSend`; `> 2` triggers Phase-2 accrual, `== 3` enables surplus event).
    pub transfer_kind: u32,
    /// `+0x10`: route mode (`2` = system-sender / activation path).
    pub route_mode: u8,
    /// `+0x18`: activation fee in 6-decimal USDC `Ntl` raw units (`0` = no activation fee).
    pub activation_fee_usdc_ntl: u64,
    /// `+0x20`: boolean flag marking `records[destination].mark = true` when `route_mode == 2`.
    pub mark_record_flag: bool,
    /// `+0x28`: transferred token index.
    pub token: u64,
    /// `+0x30`: transferred token amount in `Wei`.
    pub amount_wei: u64,
    /// `+0x38`: current spot mark price (`0` = unavailable).
    pub mark_px: u64,
    /// `+0x40`: entry-notional price argument (`0` = skip entry_ntl update).
    pub entry_px: u64,
    /// `+0x48`: signed USD notional delta passed to `0x2a8a8e0`.
    pub notional_delta: i64,
    /// `+0x50..0x64`: destination user address.
    pub destination: SpotAddress,
}

/// Minimal exchange state slice read and mutated by `0x2c01920`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpotTransferCreditState {
    pub chain_tag: u32,
    pub round: u64,
    pub height: u64,
    pub nonce: u64,
    pub has_nonce: bool,
    pub time: RawTime,
    pub chain_mode: u8,
    pub native_token: Option<u64>,
    pub tokens: Vec<SpotTokenConfig>,
    pub spot_pairs: Vec<SpotPairConfig>,
    pub fixed_tick_tokens: Vec<u64>,
    pub quote_token_to_status: BTreeMap<u64, u8>,
    pub spot_users: BTreeMap<SpotAddress, BTreeMap<u64, SpotBalanceRow>>,
    pub burned: BTreeMap<u64, u64>,
    pub pending_balances: BTreeMap<SpotAddress, BTreeMap<u64, u64>>,
    pub pending_rate_limiter: PendingRateLimiter,
    pub records: BTreeMap<SpotAddress, UserRecordRow>,
}

/// Exact overflow reporting location recorded through GOT `0x64e4ea8`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotCreditOverflowSite {
    /// `0x6487460` (`l1/src/qtys/mod.rs:835:1`): saturating unsigned `Wei` addition.
    WeiAdd,
    /// `0x6487478` (`l1/src/qtys/impl_wei.rs:6:1`): saturating unsigned `hold` subtraction.
    HoldSub,
    /// `0x6493a00` (`l1/src/qtys/impl_ntl.rs:683:1`): saturating signed record accrual addition.
    RecordAccrualAdd,
}

/// Sink observing overflow reports emitted during `0x2c01920` execution.
pub trait SpotCreditOverflowSink {
    fn report(&mut self, site: SpotCreditOverflowSite, kind: OverflowKind);
}

/// No-op overflow sink.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSpotCreditOverflowSink;

impl SpotCreditOverflowSink for NoopSpotCreditOverflowSink {
    #[inline]
    fn report(&mut self, _site: SpotCreditOverflowSite, _kind: OverflowKind) {}
}

/// Recording overflow sink preserving exact event order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingSpotCreditOverflowSink {
    pub events: Vec<(SpotCreditOverflowSite, OverflowKind)>,
}

impl SpotCreditOverflowSink for RecordingSpotCreditOverflowSink {
    #[inline]
    fn report(&mut self, site: SpotCreditOverflowSite, kind: OverflowKind) {
        self.events.push((site, kind));
    }
}

/// Recorded IOC sell invocation dispatched by `0x2c01920` to `0x2bedf20`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemIocSellCall {
    pub spot_idx: u64,
    pub limit_px: u64,
    pub order_sz: u64,
    pub tx_hash: [u8; 32],
}

/// Ledger event emitted via GOT `0x64e6ad0` (`0x3fbb2a0`) during `0x2c01920` / `0x2c03090`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpotTransferLedgerEvent {
    /// Tag `0x8000_0000_0000_000f` (`0x2c029ad`): surplus USDC transfer from `[0xee; 20]` to `dest`.
    SpotTransferSurplus {
        users: [SpotAddress; 2],
        time: RawTime,
        tx_hash: [u8; 32],
        nonce: u64,
        token_name: String,
        amount_bits: u64,
        usdc_value_bits: u64,
    },
    /// Tag `0x8000_0000_0000_0012` (`0x2c031cf`): `AccountActivationGas` for `dest`.
    AccountActivationGas {
        user: SpotAddress,
        time: RawTime,
        tx_hash: [u8; 32],
        token_name: String,
        amount_bits: u64,
    },
}

/// External orderbook boundary representing `0x2bedf20` (IOC sell by `[0xee; 20]`).
pub trait SpotConversionBook {
    fn execute_system_ioc_sell(
        &mut self,
        call: SystemIocSellCall,
        token: u64,
        system_balances: &mut BTreeMap<u64, SpotBalanceRow>,
    ) -> Result<(), String>;
}

/// Trivial no-fill conversion book (order rests/cancels with zero fill).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSpotConversionBook;

impl SpotConversionBook for NoopSpotConversionBook {
    fn execute_system_ioc_sell(
        &mut self,
        _call: SystemIocSellCall,
        _token: u64,
        _system_balances: &mut BTreeMap<u64, SpotBalanceRow>,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Panic / diverging error paths observed in `#115` `0x2c01920` and helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpotCreditError {
    /// `0x64768d8` (`l1/src/spot_meta.rs:119:33`): `Option::unwrap` on missing token index.
    OptionUnwrapSpotMeta119,
    /// `0x6476678` (`l1/src/spot_meta.rs:590:25`): `panic_bounds_check` on `spot_pairs[idx]`.
    BoundsCheckSpotMeta590,
    /// `0x644d6c0` (`l1/src/qtys/mod.rs:847:1`): `Result::unwrap` when `PURR`/`HYPE` notional `> i64::MAX`.
    ResultUnwrapQtys847,
    /// `0x6476a48` (`l1/src/spot_meta.rs:1206:57`): `Option::unwrap` on invalid `wei_decimals - sz_decimals`.
    OptionUnwrapSpotMeta1206,
    /// `0x6476a18` (`l1/src/spot_meta.rs:1074:69`): `Option::unwrap` on `10^exp` overflow in `0x3c49360`.
    OptionUnwrapSpotMeta1074,
    /// `0x6476a30` (`l1/src/spot_meta.rs:1055:9`): subtraction overflow on `wei_decimals - sz_decimals`.
    SubOverflowSpotMeta1055,
    /// `0x6476690`: debit underflow `total < amount`.
    DebitUnderflow,
}

/// Return value written by `0x2c01920` to `sret` (`[out+0x00..0x1c]`), plus observed side effects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpotTransferCreditOutcome {
    /// Exact IEEE-754 bits of `[out+0x00]` (`f64` fee paid in transferred token units).
    pub fee_f64_bits: u64,
    /// Final recipient written to `[out+0x08..0x1c]` (`destination` or `BURN_ADDRESS`).
    pub final_recipient: SpotAddress,
    /// IOC sell call made to `0x2bedf20`, if any.
    pub ioc_sell_call: Option<SystemIocSellCall>,
    /// Ledger events emitted through `0x3fbb2a0` in execution order.
    pub ledger_events: Vec<SpotTransferLedgerEvent>,
}

impl SpotTransferCreditOutcome {
    /// Decoded `f64` value of `fee_f64_bits`.
    #[inline]
    pub fn fee_f64(&self) -> f64 {
        f64::from_bits(self.fee_f64_bits)
    }
}

/// Exact `10^exp` in `u64` matching `#115` binary-exponentiation ladders (`0..=19`).
fn checked_pow10_u64(exp: u8) -> Option<u64> {
    if exp >= 32 {
        return None;
    }
    10u64.checked_pow(u32::from(exp))
}

/// Reconstructs `0x3c49360`: `10^(tokens[0].wei_decimals - tokens[token].sz_decimals)`.
pub fn quote_token_unit_px(tokens: &[SpotTokenConfig], token: u64) -> Result<u64, SpotCreditError> {
    let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    if tokens.is_empty() || idx >= tokens.len() {
        return Err(SpotCreditError::OptionUnwrapSpotMeta119);
    }
    let diff = tokens[0]
        .wei_decimals
        .checked_sub(tokens[idx].sz_decimals)
        .ok_or(SpotCreditError::SubOverflowSpotMeta1055)?;
    checked_pow10_u64(diff).ok_or(SpotCreditError::OptionUnwrapSpotMeta1074)
}

/// Reconstructs `0x4217e60`: convert `amount` (scaled by `10^(wei_dec - sz_dec)`) divided by `px` to `Wei`.
pub fn usdc_ntl_x100_to_wei(
    amount: u64,
    token: u64,
    px: u64,
    round_up: bool,
    tokens: &[SpotTokenConfig],
) -> Result<Option<u64>, SpotCreditError> {
    let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let row = tokens
        .get(idx)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    let diff = row
        .wei_decimals
        .checked_sub(row.sz_decimals)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
    let scale = checked_pow10_u64(diff).ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
    let num = u128::from(amount) * u128::from(scale);
    let den = u128::from(px);
    let mut q = num / den;
    if round_up && (num % den) != 0 {
        q += 1;
    }
    Ok(u64::try_from(q).ok())
}

/// Reconstructs `0x434f790`: convert `(wei, px)` to 6-decimal USDC `Ntl` strictly `< MAX_NTL_RAW`.
pub fn wei_to_usdc_ntl(
    wei: u64,
    token: u64,
    px: u64,
    round_up: bool,
    tokens: &[SpotTokenConfig],
) -> Result<Option<u64>, SpotCreditError> {
    let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let row = tokens
        .get(idx)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    let diff = row
        .wei_decimals
        .checked_sub(row.sz_decimals)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
    let scale = checked_pow10_u64(diff).ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
    let num = u128::from(wei) * u128::from(px);
    let den = u128::from(scale) * 100u128;
    let mut q = num / den;
    if round_up && (num % den) != 0 {
        q += 1;
    }
    if q < u128::from(MAX_NTL_RAW) {
        Ok(Some(q as u64))
    } else {
        Ok(None)
    }
}

/// Reconstructs `0x434f580`: truncate `Wei` to `Sz` lots (`wei / 10^(wei_dec - sz_dec)`).
pub fn wei_to_sz_lots(
    wei: u64,
    token: u64,
    tokens: &[SpotTokenConfig],
) -> Result<u64, SpotCreditError> {
    let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let row = tokens
        .get(idx)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    let diff = row
        .wei_decimals
        .checked_sub(row.sz_decimals)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
    let scale = checked_pow10_u64(diff).ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
    Ok(wei / scale)
}

/// Reconstructs `0x434f660`: compute `(wei * px) / scale` with overflow fallback `(wei / scale) * px`.
pub fn wei_times_px_div_scale(
    wei: u64,
    token: u64,
    px: u64,
    tokens: &[SpotTokenConfig],
) -> Result<Option<u64>, SpotCreditError> {
    let scale = if token == 0 {
        1
    } else {
        let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
        let row = tokens
            .get(idx)
            .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
        let diff = row
            .wei_decimals
            .checked_sub(row.sz_decimals)
            .ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
        checked_pow10_u64(diff).ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?
    };
    if let Some(prod) = wei.checked_mul(px) {
        Ok(Some(prod / scale))
    } else {
        Ok((wei / scale).checked_mul(px))
    }
}

/// Reconstructs `0x2892150` + `0x3d1a200`: spot price tick size for `(spot_idx, px)`.
pub fn spot_px_tick_size(
    state: &SpotTransferCreditState,
    spot_idx: u64,
    px: u64,
) -> Result<u64, SpotCreditError> {
    let pair_i = usize::try_from(spot_idx).map_err(|_| SpotCreditError::BoundsCheckSpotMeta590)?;
    let pair = state
        .spot_pairs
        .get(pair_i)
        .ok_or(SpotCreditError::BoundsCheckSpotMeta590)?;
    if state.fixed_tick_tokens.contains(&pair.base_token) {
        return Ok(FIXED_TICK_OVERRIDE);
    }
    let mut tick: u64 = if px < 100_000 {
        1
    } else if px < 1_000_000 {
        10
    } else if px < 10_000_000 {
        100
    } else if px < 100_000_000 {
        1_000
    } else if px < 1_000_000_000 {
        10_000
    } else if px < 10_000_000_000 {
        100_000
    } else if px < 100_000_000_000 {
        1_000_000
    } else if px < 1_000_000_000_000 {
        10_000_000
    } else if px < 10_000_000_000_000 {
        100_000_000
    } else if px < 100_000_000_000_000 {
        1_000_000_000
    } else if px < 1_000_000_000_000_000 {
        10_000_000_000
    } else if px < 10_000_000_000_000_000 {
        100_000_000_000
    } else if px < 100_000_000_000_000_000 {
        1_000_000_000_000
    } else if px < 1_000_000_000_000_000_000 {
        10_000_000_000_000
    } else if px < 10_000_000_000_000_000_000 {
        100_000_000_000_000
    } else {
        1_000_000_000_000_000
    };

    let quote_i =
        usize::try_from(pair.quote_token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let base_i =
        usize::try_from(pair.base_token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let quote_row = state
        .tokens
        .get(quote_i)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    let base_row = state
        .tokens
        .get(base_i)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    let diff = quote_row
        .wei_decimals
        .checked_sub(base_row.sz_decimals)
        .ok_or(SpotCreditError::SubOverflowSpotMeta1055)?;
    if let Some(cap) = checked_pow10_u64(diff)
        && cap < tick
    {
        tick = cap;
    }
    Ok(tick)
}

/// Reconstructs `0x2891cb0` (`spot_slippage_limit_px`): adjust `mark_px` by `±slippage`, round,
/// snap to tick (rounding up by 1 tick when `is_sell` is true).
pub fn spot_slippage_limit_px(
    state: &SpotTransferCreditState,
    spot_idx: u64,
    is_sell: bool,
    mark_px: u64,
    slippage: f64,
) -> Result<u64, SpotCreditError> {
    let signed_slip = if is_sell { -slippage } else { slippage };
    let scaled = (mark_px as f64) * (1.0 + signed_slip);
    let rounded = scaled.round();
    let nonneg = if rounded > 0.0 { rounded } else { 0.0 };
    let clamped_f64 = if !nonneg.is_finite() {
        0.0
    } else if nonneg > 18_446_744_073_709_551_616.0 {
        18_446_744_073_709_551_616.0
    } else {
        nonneg
    };
    let as_u64 = if clamped_f64 > 18_446_744_073_709_549_568.0 {
        u64::MAX
    } else if clamped_f64 >= 0.0 {
        clamped_f64 as u64
    } else {
        0
    };
    let base_px = as_u64.max(1);
    let tick = spot_px_tick_size(state, spot_idx, base_px)?;
    let q = base_px / tick;
    let adj_q = if is_sell { q.saturating_add(1) } else { q };
    match adj_q.checked_mul(tick) {
        Some(v) => Ok(v.max(1)),
        None => Ok(u64::MAX),
    }
}

/// Reconstructs `0x421dc00` fast path (`chain_mode < 2`): deterministic synthetic transaction hash.
pub fn synthetic_tx_hash(height: u64, round: u64, nonce: u64) -> [u8; 32] {
    const MUL: u64 = 0xf135_7aea_2e62_a9c5;
    const SEEDS: [u64; 4] = [
        0x89ab_d751_7315_4e28,
        0xea62_407f_f1ea_5bb8,
        0xb182_5c50_e63c_e358,
        0x78c3_727a_7176_2f98,
    ];
    let s = height
        .wrapping_mul(MUL)
        .wrapping_add(round)
        .wrapping_mul(MUL);
    let mut out = [0u8; 32];
    for (i, &seed) in SEEDS.iter().enumerate() {
        let w = seed
            .wrapping_mul(MUL)
            .wrapping_add(nonce)
            .wrapping_add(s)
            .wrapping_mul(MUL)
            .rotate_left(20)
            .swap_bytes();
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }

    fn trim_be(v: u64) -> ([u8; 8], usize) {
        let be = v.to_be_bytes();
        let skip = be.iter().take_while(|&&b| b == 0).count();
        (be, skip)
    }

    let (hb, hs) = trim_be(height);
    let hlen = 8 - hs;
    let mut pos = 10;
    out[pos] = hlen as u8;
    out[pos + 1..pos + 1 + hlen].copy_from_slice(&hb[hs..]);
    pos += 1 + hlen;

    let (rb, rs) = trim_be(round);
    let rlen = 8 - rs;
    out[pos] = rlen as u8;
    out[pos + 1..pos + 1 + rlen].copy_from_slice(&rb[rs..]);
    pos += 1 + rlen;

    let (nb, ns) = trim_be(nonce);
    let nlen = 8 - ns;
    if 32 - pos > nlen {
        out[pos] = nlen as u8;
        out[pos + 1..pos + 1 + nlen].copy_from_slice(&nb[ns..]);
    }
    out
}

fn compute_tx_hash(state: &SpotTransferCreditState) -> [u8; 32] {
    if state.chain_tag == 1 {
        synthetic_tx_hash(state.height, state.round, 0)
    } else {
        [0u8; 32]
    }
}

/// Reconstructs `0x421b2e0` (regular token branch): `"USDC"` for token 0, else `tokens[token].name`.
fn token_display_name(tokens: &[SpotTokenConfig], token: u64) -> Result<String, SpotCreditError> {
    if token == 0 {
        return Ok("USDC".to_string());
    }
    let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let row = tokens
        .get(idx)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    Ok(row.name.clone())
}

/// Reconstructs `0x3bf61d0` + `0x3c11570`: spot mark price in USDC for `token != 0`.
fn spot_mark_px_if_not_usdc(
    state: &SpotTransferCreditState,
    token: u64,
) -> Result<u64, SpotCreditError> {
    if token == 0 {
        return Ok(0);
    }
    let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let row = state
        .tokens
        .get(idx)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    for &pair_idx in &row.spot_pairs {
        let pi = usize::try_from(pair_idx).map_err(|_| SpotCreditError::BoundsCheckSpotMeta590)?;
        let pair = state
            .spot_pairs
            .get(pi)
            .ok_or(SpotCreditError::BoundsCheckSpotMeta590)?;
        if pair.quote_token == 0 {
            return Ok(pair.mid_px);
        }
    }
    // Single-hop quote fallback (`0x3bf640c..0x3bf64ab`) when no direct USDC pair exists.
    if let Some(&first_pair_idx) = row.spot_pairs.first() {
        let pi =
            usize::try_from(first_pair_idx).map_err(|_| SpotCreditError::BoundsCheckSpotMeta590)?;
        let first_pair = state
            .spot_pairs
            .get(pi)
            .ok_or(SpotCreditError::BoundsCheckSpotMeta590)?;
        let qi = usize::try_from(first_pair.quote_token)
            .map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
        let quote_row = state
            .tokens
            .get(qi)
            .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
        for &q_pair_idx in &quote_row.spot_pairs {
            let qpi =
                usize::try_from(q_pair_idx).map_err(|_| SpotCreditError::BoundsCheckSpotMeta590)?;
            let q_pair = state
                .spot_pairs
                .get(qpi)
                .ok_or(SpotCreditError::BoundsCheckSpotMeta590)?;
            if q_pair.quote_token == 0 {
                // Reconstructs `0x3c201e0`: `(base_mid * quote_mid) / 10^(q_wei_dec - q_sz_dec)`
                // with `#115`'s exact overflow fallback.
                let quote_mid = q_pair.mid_px;
                let base_mid = first_pair.mid_px;
                let q_diff = quote_row
                    .wei_decimals
                    .checked_sub(quote_row.sz_decimals)
                    .ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
                let q_scale =
                    checked_pow10_u64(q_diff).ok_or(SpotCreditError::OptionUnwrapSpotMeta1206)?;
                let res = if let Some(prod) = quote_mid.checked_mul(base_mid) {
                    prod / q_scale
                } else if quote_mid % q_scale == 0 {
                    (quote_mid / q_scale).checked_mul(base_mid).unwrap_or(0)
                } else if base_mid % q_scale == 0 {
                    (base_mid / q_scale).checked_mul(quote_mid).unwrap_or(0)
                } else {
                    let (hi, lo) = if base_mid > quote_mid {
                        (base_mid, quote_mid)
                    } else {
                        (quote_mid, base_mid)
                    };
                    (hi / q_scale).checked_mul(lo).unwrap_or(0)
                };
                return Ok(res);
            }
        }
    }
    Ok(0)
}

/// Compute clamped/checked USD notional for `wei` of `token`, matching `0x2c01f51..0x2c01fe1` +
/// `0x2c025ed..0x2c0263b`, `0x2bfd170..0x2bfd323`, and `0x2c01763..0x2c01818`.
fn token_wei_to_capped_notional(
    state: &SpotTransferCreditState,
    token: u64,
    wei: u64,
) -> Result<i64, SpotCreditError> {
    if token == 0 {
        return Ok((wei / 100) as i64);
    }
    let px = spot_mark_px_if_not_usdc(state, token)?;
    if px == 0 {
        return Ok(0);
    }
    let raw = wei_to_usdc_ntl(wei, token, px, false, &state.tokens)?.unwrap_or(0);
    let uncapped = if token == PURR_TOKEN_ID {
        true
    } else {
        let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
        let row = state
            .tokens
            .get(idx)
            .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
        row.name.as_bytes() == b"HYPE"
    };
    if uncapped {
        if raw > i64::MAX as u64 {
            return Err(SpotCreditError::ResultUnwrapQtys847);
        }
        Ok(raw as i64)
    } else {
        Ok(raw.min(NON_PURR_HYPE_NOTIONAL_CAP) as i64)
    }
}

/// Reconstructs `0x2a8a8e0`: accrue `delta / 10_000` into `records[user].val_a` and
/// `(if flag { other } else { delta }) / 10_000` into `records[user].val_b`.
fn accrue_user_record(
    state: &mut SpotTransferCreditState,
    user: SpotAddress,
    delta: i64,
    use_other_for_b: bool,
    other: i64,
    sink: &mut impl SpotCreditOverflowSink,
) {
    let row = state.records.entry(user).or_default();
    let d_a = delta / RECORD_ACCRUAL_DIVISOR;
    row.val_a = match row.val_a.checked_add(d_a) {
        Some(v) => v,
        None => {
            sink.report(
                SpotCreditOverflowSite::RecordAccrualAdd,
                OverflowKind::SignedAdd,
            );
            row.val_a.saturating_add(d_a)
        }
    };
    let d_b = (if use_other_for_b { other } else { delta }) / RECORD_ACCRUAL_DIVISOR;
    row.val_b = match row.val_b.checked_add(d_b) {
        Some(v) => v,
        None => {
            sink.report(
                SpotCreditOverflowSite::RecordAccrualAdd,
                OverflowKind::SignedAdd,
            );
            row.val_b.saturating_add(d_b)
        }
    };
}

/// Reconstructs `0x3bf4b00`: try to reserve `amount` on `spot_users[user][token].hold`.
fn try_hold(
    state: &mut SpotTransferCreditState,
    user: SpotAddress,
    token: u64,
    amount: u64,
) -> bool {
    let Ok(idx) = usize::try_from(token) else {
        return false;
    };
    if idx >= state.tokens.len() {
        return false;
    }
    if amount == 0 {
        return true;
    }
    let Some(user_bals) = state.spot_users.get_mut(&user) else {
        return false;
    };
    let row = user_bals.entry(token).or_default();
    match row.hold.checked_add(amount) {
        Some(new_hold) if new_hold <= row.total => {
            row.hold = new_hold;
            true
        }
        _ => false,
    }
}

/// Reconstructs `0x3bfa910`: credit (`is_debit = false`) or debit (`is_debit = true`) a user's
/// spot balance and update `entry_ntl` when `px != 0 && token != 0`.
fn apply_balance_delta(
    state: &mut SpotTransferCreditState,
    user: SpotAddress,
    token: u64,
    is_debit: bool,
    amount: u64,
    px: u64,
    sink: &mut impl SpotCreditOverflowSink,
) -> Result<(), SpotCreditError> {
    let row_before = *state
        .spot_users
        .entry(user)
        .or_default()
        .entry(token)
        .or_default();
    let old_total = row_before.total;
    let mut row = row_before;
    if is_debit {
        row.total = old_total
            .checked_sub(amount)
            .ok_or(SpotCreditError::DebitUnderflow)?;
        row.hold = match row.hold.checked_sub(amount) {
            Some(v) => v,
            None => {
                sink.report(SpotCreditOverflowSite::HoldSub, OverflowKind::UnsignedSub);
                0
            }
        };
    } else {
        row.total = match old_total.checked_add(amount) {
            Some(v) => v,
            None => {
                sink.report(SpotCreditOverflowSite::WeiAdd, OverflowKind::UnsignedAdd);
                u64::MAX
            }
        };
    }
    if px != 0 && token != 0 {
        if is_debit {
            let rem = old_total.saturating_sub(amount);
            if row.entry_ntl == 0 {
                row.entry_ntl = wei_times_px_div_scale(rem, token, px, &state.tokens)?.unwrap_or(0);
            } else if row.entry_ntl < MAX_NTL_RAW {
                let ratio = if old_total == 0 {
                    0.0
                } else {
                    (rem as f64) / (old_total as f64)
                };
                let prod = (row.entry_ntl as f64) * ratio;
                let clamped = if !prod.is_finite() {
                    0.0
                } else if prod > 9_223_372_036_854_775_808.0 {
                    9_223_372_036_854_775_808.0
                } else {
                    prod
                };
                let as_i64 = if clamped.is_nan() {
                    0
                } else if clamped > 9_223_372_036_854_774_784.0 {
                    i64::MAX
                } else {
                    clamped as i64
                };
                row.entry_ntl = if as_i64 <= 0 { 0 } else { as_i64 as u64 };
            }
        } else {
            let sum_wrap = old_total.wrapping_add(amount);
            let eff_wei = if row.entry_ntl != 0 || sum_wrap <= amount {
                amount
            } else {
                sum_wrap
            };
            if let Some(delta_ntl) = wei_times_px_div_scale(eff_wei, token, px, &state.tokens)?
                && let Some(new_ntl) = row.entry_ntl.checked_add(delta_ntl)
            {
                row.entry_ntl = new_ntl;
            }
        }
    }
    state.spot_users.entry(user).or_default().insert(token, row);
    Ok(())
}

/// Saturating addition into `state.burned[token]` (`0x3cd0da0` + `0x3f14f20` + `0x6487460`).
fn add_burned(
    state: &mut SpotTransferCreditState,
    token: u64,
    amount: u64,
    sink: &mut impl SpotCreditOverflowSink,
) {
    let slot = state.burned.entry(token).or_insert(0);
    *slot = match slot.checked_add(amount) {
        Some(v) => v,
        None => {
            sink.report(SpotCreditOverflowSite::WeiAdd, OverflowKind::UnsignedAdd);
            u64::MAX
        }
    };
}

/// Reconstructs `0x3bfa340`: hold, debit, and burn `amount` of `token` from `user`.
fn burn_user_balance(
    state: &mut SpotTransferCreditState,
    user: SpotAddress,
    token: u64,
    amount: u64,
    px: u64,
    sink: &mut impl SpotCreditOverflowSink,
) -> Result<bool, SpotCreditError> {
    if amount != 0 {
        if !try_hold(state, user, token, amount) {
            return Ok(false);
        }
        apply_balance_delta(state, user, token, true, amount, px, sink)?;
    }
    add_burned(state, token, amount, sink);
    Ok(true)
}

/// Reconstructs `0x3bfc100`: sweep and burn `[0xee; 20]`'s entire `token` balance if non-zero.
fn burn_system_ee_balance(
    state: &mut SpotTransferCreditState,
    token: u64,
    px: u64,
    sink: &mut impl SpotCreditOverflowSink,
) -> Result<(), SpotCreditError> {
    let total = state
        .spot_users
        .entry(SYSTEM_CONVERSION_USER)
        .or_default()
        .get(&token)
        .map_or(0, |r| r.total);
    if total == 0 {
        return Ok(());
    }
    if !try_hold(state, SYSTEM_CONVERSION_USER, token, total) {
        return Ok(());
    }
    apply_balance_delta(state, SYSTEM_CONVERSION_USER, token, true, total, px, sink)?;
    add_burned(state, token, total, sink);
    Ok(())
}

/// Reconstructs `0x3bfac10`: escrow `amount` into `pending_balances[dest][token]` if already
/// present or admitted by `pending_rate_limiter`.
fn try_escrow_pending(
    state: &mut SpotTransferCreditState,
    dest: SpotAddress,
    token: u64,
    amount: u64,
    time: RawTime,
    sink: &mut impl SpotCreditOverflowSink,
) -> bool {
    if !state.pending_balances.contains_key(&dest) {
        if !state.pending_rate_limiter.allow(time) {
            return false;
        }
        state.pending_balances.insert(dest, BTreeMap::new());
    }
    let user_map = state.pending_balances.entry(dest).or_default();
    let slot = user_map.entry(token).or_insert(0);
    *slot = match slot.checked_add(amount) {
        Some(v) => v,
        None => {
            sink.report(SpotCreditOverflowSite::WeiAdd, OverflowKind::UnsignedAdd);
            u64::MAX
        }
    };
    true
}

/// Reconstructs `0x2c01570`: remove and release all escrowed pending balances for `dest`.
fn release_pending_balances(
    state: &mut SpotTransferCreditState,
    dest: SpotAddress,
    sink: &mut impl SpotCreditOverflowSink,
) -> Result<(), SpotCreditError> {
    let Some(pending) = state.pending_balances.remove(&dest) else {
        return Ok(());
    };
    for (token, amount) in pending {
        let px = spot_mark_px_if_not_usdc(state, token)?;
        apply_balance_delta(state, dest, token, false, amount, px, sink)?;
        let ntl = token_wei_to_capped_notional(state, token, amount)?;
        accrue_user_record(state, dest, ntl, true, 0, sink);
    }
    Ok(())
}

/// Reconstructs `0x2bfd0c0`: transfer `amount` of `token` from `from` to `to` and update records.
fn transfer_between_users(
    state: &mut SpotTransferCreditState,
    from: SpotAddress,
    to: SpotAddress,
    token: u64,
    amount: u64,
    entry_px: u64,
    sink: &mut impl SpotCreditOverflowSink,
) -> Result<bool, SpotCreditError> {
    if amount == 0 {
        return Ok(true);
    }
    if !try_hold(state, from, token, amount) {
        return Ok(false);
    }
    apply_balance_delta(state, from, token, true, amount, entry_px, sink)?;
    apply_balance_delta(state, to, token, false, amount, entry_px, sink)?;
    if token == 0 {
        let ntl = (amount / 100) as i64;
        accrue_user_record(state, from, ntl.wrapping_neg(), true, 0, sink);
        accrue_user_record(state, to, ntl, true, 0, sink);
    } else {
        let from_ntl = token_wei_to_capped_notional(state, token, amount)?;
        accrue_user_record(state, from, from_ntl.wrapping_neg(), true, 0, sink);
        let to_ntl = token_wei_to_capped_notional(state, token, amount)?;
        accrue_user_record(state, to, to_ntl, true, 0, sink);
    }
    Ok(true)
}

/// Reconstructs `0x2c03090`: emit `AccountActivationGas` event and return `spent_wei / 10^wei_dec`.
fn emit_activation_gas_and_fee_f64(
    state: &SpotTransferCreditState,
    dest: SpotAddress,
    spent_wei: u64,
    token: u64,
    events: &mut Vec<SpotTransferLedgerEvent>,
) -> Result<u64, SpotCreditError> {
    if spent_wei == 0 {
        return Ok(0.0f64.to_bits());
    }
    let token_name = token_display_name(&state.tokens, token)?;
    let tx_hash = compute_tx_hash(state);
    let idx = usize::try_from(token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
    let row = state
        .tokens
        .get(idx)
        .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
    let div = DECIMAL_DIVISORS[usize::from(row.wei_decimals)];
    let fee_f64 = (spent_wei as f64) / div;
    events.push(SpotTransferLedgerEvent::AccountActivationGas {
        user: dest,
        time: state.time,
        tx_hash,
        token_name,
        amount_bits: fee_f64.to_bits(),
    });
    Ok(fee_f64.to_bits())
}

/// Check if `token` is present in `quote_token_to_status` with `status != 1`.
fn is_enabled_quote_token(state: &SpotTransferCreditState, token: u64) -> bool {
    matches!(state.quote_token_to_status.get(&token), Some(&st) if st != 1)
}

/// Look up `spot_users[user][token].total`, defaulting to `0`.
fn user_token_total(state: &SpotTransferCreditState, user: SpotAddress, token: u64) -> u64 {
    state
        .spot_users
        .get(&user)
        .and_then(|m| m.get(&token))
        .map_or(0, |r| r.total)
}

/// Reconstructs `#115` `0x2c01920..0x2c02dc9`: Spot Token Transfer Credit Execution Body.
pub fn execute_spot_transfer_credit(
    state: &mut SpotTransferCreditState,
    req: &SpotTransferCreditRequest,
    book: &mut impl SpotConversionBook,
    sink: &mut impl SpotCreditOverflowSink,
) -> Result<SpotTransferCreditOutcome, SpotCreditError> {
    let is_mode2 = req.route_mode == 2;
    let activate_via_fee = is_mode2 && req.activation_fee_usdc_ntl != 0;
    let mut ledger_events = Vec::new();
    let mut ioc_sell_call = None;

    // Phase 1 (`0x2c01991..0x2c01b48`): try direct fee sizing in `req.token`.
    let mut direct_fee_wei: u64 = 0;
    let mut enter_escrow_or_convert = false;
    if activate_via_fee {
        let fee_px_opt = if is_enabled_quote_token(state, req.token) {
            Some(quote_token_unit_px(&state.tokens, req.token)?)
        } else if state.native_token == Some(req.token) && req.mark_px != 0 {
            Some(req.mark_px)
        } else {
            None
        };
        if let Some(fee_px) = fee_px_opt {
            if req.activation_fee_usdc_ntl <= MAX_ACTIVATION_FEE_USDC_NTL {
                let fee_ntl_x100 = req.activation_fee_usdc_ntl * 100;
                if let Some(fee_wei) =
                    usdc_ntl_x100_to_wei(fee_ntl_x100, req.token, fee_px, false, &state.tokens)?
                {
                    if fee_wei <= req.amount_wei {
                        direct_fee_wei = fee_wei;
                    } else {
                        enter_escrow_or_convert = true;
                    }
                } else {
                    enter_escrow_or_convert = true;
                }
            } else {
                enter_escrow_or_convert = true;
            }
        } else {
            enter_escrow_or_convert = true;
        }
    }

    // Phase 1 fallback (`0x2c01c04..0x2c02b83`): escrow into pending balances or auto-convert via `[0xee; 20]`.
    if enter_escrow_or_convert {
        if try_escrow_pending(
            state,
            req.destination,
            req.token,
            req.amount_wei,
            state.time,
            sink,
        ) {
            return Ok(SpotTransferCreditOutcome {
                fee_f64_bits: 0.0f64.to_bits(),
                final_recipient: req.destination,
                ioc_sell_call,
                ledger_events,
            });
        }

        // Sweep any pre-existing `[0xee; 20]` balance of `req.token` before crediting `req.amount_wei`.
        if user_token_total(state, SYSTEM_CONVERSION_USER, req.token) != 0 {
            burn_system_ee_balance(state, req.token, req.mark_px, sink)?;
        }
        apply_balance_delta(
            state,
            SYSTEM_CONVERSION_USER,
            req.token,
            false,
            req.amount_wei,
            req.mark_px,
            sink,
        )?;
        accrue_user_record(
            state,
            SYSTEM_CONVERSION_USER,
            req.notional_delta,
            true,
            0,
            sink,
        );

        // Scan `tokens[req.token].spot_pairs` for the first USDC-quoted spot pair (`quote_token == 0`).
        let token_idx =
            usize::try_from(req.token).map_err(|_| SpotCreditError::OptionUnwrapSpotMeta119)?;
        let token_pairs = state
            .tokens
            .get(token_idx)
            .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?
            .spot_pairs
            .clone();
        let mut usdc_spot_idx: Option<u64> = None;
        for pair_idx in token_pairs {
            let pi =
                usize::try_from(pair_idx).map_err(|_| SpotCreditError::BoundsCheckSpotMeta590)?;
            let pair = state
                .spot_pairs
                .get(pi)
                .ok_or(SpotCreditError::BoundsCheckSpotMeta590)?;
            if pair.quote_token == 0 {
                usdc_spot_idx = Some(pair_idx);
                break;
            }
        }

        let mut converted_enough_usdc = false;
        let mut refund_recipient = BURN_ADDRESS;
        let mut fee_usdc_wei: u64 = 0;

        if let Some(spot_idx) = usdc_spot_idx
            && is_enabled_quote_token(state, 0)
        {
            let px_usdc = quote_token_unit_px(&state.tokens, 0)?;
            if req.activation_fee_usdc_ntl <= MAX_ACTIVATION_FEE_USDC_NTL {
                let fee_ntl_x100 = req.activation_fee_usdc_ntl * 100;
                if let Some(usdc_wei) =
                    usdc_ntl_x100_to_wei(fee_ntl_x100, 0, px_usdc, false, &state.tokens)?
                    && req.mark_px != 0
                {
                    fee_usdc_wei = usdc_wei;
                    let limit_px = spot_slippage_limit_px(
                        state,
                        spot_idx,
                        true,
                        req.mark_px,
                        CONVERSION_SLIPPAGE,
                    )?;
                    let sell_sz = fee_ntl_x100.div_ceil(limit_px);
                    let max_sz = wei_to_sz_lots(req.amount_wei, req.token, &state.tokens)?;
                    let order_sz = sell_sz.min(max_sz);
                    if order_sz != 0 {
                        let tx_hash = compute_tx_hash(state);
                        let call = SystemIocSellCall {
                            spot_idx,
                            limit_px,
                            order_sz,
                            tx_hash,
                        };
                        ioc_sell_call = Some(call);
                        let sys_bals = state.spot_users.entry(SYSTEM_CONVERSION_USER).or_default();
                        let _ = book.execute_system_ioc_sell(call, req.token, sys_bals);
                        let usdc_after = user_token_total(state, SYSTEM_CONVERSION_USER, 0);
                        if usdc_after >= fee_usdc_wei {
                            converted_enough_usdc = true;
                            refund_recipient = req.destination;
                        }
                    }
                }
            }
        }

        // Post-swap settlement (`0x2c022e9..0x2c02a1d`): sweep remaining `req.token` and `USDC`.
        let rem_token_wei = user_token_total(state, SYSTEM_CONVERSION_USER, req.token);
        if !transfer_between_users(
            state,
            SYSTEM_CONVERSION_USER,
            refund_recipient,
            req.token,
            rem_token_wei,
            req.entry_px,
            sink,
        )? {
            return Ok(SpotTransferCreditOutcome {
                fee_f64_bits: 0.0f64.to_bits(),
                final_recipient: BURN_ADDRESS,
                ioc_sell_call,
                ledger_events,
            });
        }

        let usdc_total = user_token_total(state, SYSTEM_CONVERSION_USER, 0);
        if !transfer_between_users(
            state,
            SYSTEM_CONVERSION_USER,
            refund_recipient,
            0,
            usdc_total,
            0,
            sink,
        )? {
            return Ok(SpotTransferCreditOutcome {
                fee_f64_bits: 0.0f64.to_bits(),
                final_recipient: refund_recipient,
                ioc_sell_call,
                ledger_events,
            });
        }

        if !converted_enough_usdc {
            return Ok(SpotTransferCreditOutcome {
                fee_f64_bits: 0.0f64.to_bits(),
                final_recipient: BURN_ADDRESS,
                ioc_sell_call,
                ledger_events,
            });
        }

        if fee_usdc_wei != 0 {
            if !burn_user_balance(state, req.destination, 0, fee_usdc_wei, 0, sink)? {
                return Ok(SpotTransferCreditOutcome {
                    fee_f64_bits: 0.0f64.to_bits(),
                    final_recipient: req.destination,
                    ioc_sell_call,
                    ledger_events,
                });
            }
            accrue_user_record(
                state,
                req.destination,
                ((fee_usdc_wei / 100) as i64).wrapping_neg(),
                true,
                0,
                sink,
            );
        }

        release_pending_balances(state, req.destination, sink)?;

        if let Some(surplus_usdc_wei) = usdc_total.checked_sub(fee_usdc_wei)
            && req.transfer_kind == 3
            && surplus_usdc_wei != 0
        {
            let tx_hash = compute_tx_hash(state);
            let token_name = token_display_name(&state.tokens, 0)?;
            let usdc_row = state
                .tokens
                .first()
                .ok_or(SpotCreditError::OptionUnwrapSpotMeta119)?;
            let amount_f64 =
                (surplus_usdc_wei as f64) / DECIMAL_DIVISORS[usize::from(usdc_row.wei_decimals)];
            let usdc_val_f64 = ((surplus_usdc_wei / 100) as f64) / 1_000_000.0;
            let nonce = if state.has_nonce { state.nonce } else { 0 };
            ledger_events.push(SpotTransferLedgerEvent::SpotTransferSurplus {
                users: [SYSTEM_CONVERSION_USER, req.destination],
                time: state.time,
                tx_hash,
                nonce,
                token_name,
                amount_bits: amount_f64.to_bits(),
                usdc_value_bits: usdc_val_f64.to_bits(),
            });
        }

        let spent_token_wei = req.amount_wei.saturating_sub(rem_token_wei);
        let fee_f64_bits = emit_activation_gas_and_fee_f64(
            state,
            req.destination,
            spent_token_wei,
            req.token,
            &mut ledger_events,
        )?;
        return Ok(SpotTransferCreditOutcome {
            fee_f64_bits,
            final_recipient: req.destination,
            ioc_sell_call,
            ledger_events,
        });
    }

    // Phase 2 (`0x2c01b48..0x2c01fe5`, `0x2c02c16..0x2c02cbb`): normal credit + optional direct fee burn.
    if is_mode2 && req.mark_record_flag {
        state.records.entry(req.destination).or_default().mark = true;
    }

    apply_balance_delta(
        state,
        req.destination,
        req.token,
        false,
        req.amount_wei,
        req.entry_px,
        sink,
    )?;

    if req.transfer_kind > 2 {
        accrue_user_record(state, req.destination, req.notional_delta, true, 0, sink);
    }

    release_pending_balances(state, req.destination, sink)?;

    if !activate_via_fee || direct_fee_wei == 0 {
        return Ok(SpotTransferCreditOutcome {
            fee_f64_bits: 0.0f64.to_bits(),
            final_recipient: req.destination,
            ioc_sell_call,
            ledger_events,
        });
    }

    if !try_hold(state, req.destination, req.token, direct_fee_wei) {
        return Ok(SpotTransferCreditOutcome {
            fee_f64_bits: 0.0f64.to_bits(),
            final_recipient: req.destination,
            ioc_sell_call,
            ledger_events,
        });
    }

    apply_balance_delta(
        state,
        req.destination,
        req.token,
        true,
        direct_fee_wei,
        req.mark_px,
        sink,
    )?;
    add_burned(state, req.token, direct_fee_wei, sink);
    let fee_ntl = token_wei_to_capped_notional(state, req.token, direct_fee_wei)?;
    accrue_user_record(
        state,
        req.destination,
        fee_ntl.wrapping_neg(),
        true,
        0,
        sink,
    );
    let fee_f64_bits = emit_activation_gas_and_fee_f64(
        state,
        req.destination,
        direct_fee_wei,
        req.token,
        &mut ledger_events,
    )?;

    Ok(SpotTransferCreditOutcome {
        fee_f64_bits,
        final_recipient: req.destination,
        ioc_sell_call,
        ledger_events,
    })
}
