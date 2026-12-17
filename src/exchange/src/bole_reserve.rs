//! Node #115 Borrow-Lend (`bole`) `Reserve` fixed-point accounting, kinked
//! interest-rate curve, interest accrual, protocol equity/solvency check, and
//! target-utilization liquidity bounds.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Anchored FDEs in `artifacts/node/115/hl-node` (`work/index/node-115-fde.tsv`
//! #53062..#53069 + #53017, all pure fixed-point math):
//! - `0x369ff10..0x36a003e` (302 B): `Reserve::utilization_scaled` (`0..=10^14`)
//! - `0x36a0040..0x36a01f9` (441 B): `Reserve::protocol_equity_and_solvency_check`
//! - `0x36a0200..0x36a08ad` (1,709 B): `Reserve::accrue_interest`
//! - `0x36a08b0..0x36a09e8` (312 B): `Reserve::utilization_bps` (`0..=10_000`)
//! - `0x36a09f0..0x36a0b25` (309 B): `Reserve::utilization_f64` (`0.0..=1.0`)
//! - `0x36a0b30..0x36a0d72` (578 B): `Reserve::yearly_borrow_rate_bps`
//! - `0x36a0d80..0x36a0fd6` (598 B): `Reserve::yearly_borrow_rate_f64`
//! - `0x36a0fe0..0x36a1327` (839 B): `Reserve::max_delta_wei_for_target_utilization`
//! - `0x36939f0..0x3693bc1` (465 B): user leg minimum-notional dust check (`$100` = `0x5f5e100`)

#![forbid(unsafe_code)]

/// Fixed-point index and rate scale `10^14` (`0x5af3107a4000`), verified at
/// `0x369ff32`, `0x36a0062`, `0x36a0294`, `0x36a0680`, `0x36a08d2`, `0x36a0a12`,
/// `0x36a0b4f`, `0x36a0e52`, `0x36a1015`, and `.rodata 0x459378` (`1e14_f64`).
pub const BOLE_SCALE: u64 = 100_000_000_000_000;

/// Divisor `10^10` converting `BOLE_SCALE` (`10^14`) fractions to basis points
/// (`10^4`), implemented via magic multipliers `0x6df37f675ef7 >> 80` at
/// `0x36a09bb..0x36a09cb` and `0xdbe6fecebdedd5bf >> 97` at `0x36a0ce1..0x36a0cf4`.
pub const BOLE_BPS_DIVISOR: u64 = 10_000_000_000;

/// Milliseconds per Julian year (`365.25 * 86_400 * 1_000 = 31_557_600_000 =
/// 0x758fac300`), verified at `0x36a062e` in `Reserve::accrue_interest`.
pub const BOLE_YEAR_MS: u64 = 31_557_600_000;

/// Minimum non-zero leg notional constant `0x5f5e100` (`100_000_000` in 1e-6 USD
/// = `$100`), passed to `0x4217e60` at `0x3693b7c`.
pub const BOLE_MIN_LEG_NTL: u64 = 100_000_000;

/// Error tags returned by node #115 `Reserve` fixed-point methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BoleMathError {
    /// Tag `0x02`: non-zero rounded output from zero input shares.
    ZeroInputNonZeroOutput = 0x02,
    /// Tag `0x03`: `u64` / `u128` arithmetic overflow (`> u64::MAX`).
    Overflow = 0x03,
    /// Tag `0x06`: division by zero (`target_utilization == 0` or `index == 0`).
    DivisionByZero = 0x06,
    /// Tag `0x07`: non-zero leg value below minimum notional (`0x3693ba1`).
    BelowMinNotional = 0x07,
    /// Tag `0x10`: pool insolvency (`pool_cash + borrow_wei < supply_wei + pending_fee`,
    /// verified at `0x36a0123..0x36a0128`).
    Insolvency = 0x10,
}

/// Piecewise-linear kinked yearly borrow-rate curve (`Reserve` offsets `0x80..0xa0`),
/// all values scaled by [`BOLE_SCALE`] (`10^14` = 100%).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YearlyRateCurve {
    /// Offset `0x80`: yearly rate at 0% utilization.
    pub base_rate: u64,
    /// Offset `0x88`: yearly rate at 100% utilization.
    pub max_rate: u64,
    /// Offset `0x90`: yearly rate at the kink (`optimal_utilization`).
    pub kink_rate: u64,
    /// Offset `0x98`: utilization kink (`0..=BOLE_SCALE`).
    pub optimal_utilization: u64,
}

impl YearlyRateCurve {
    /// Scaled annual rate for a utilization in `0..=BOLE_SCALE`.
    /// See 0x36a0387..0x36a04bc, 0x36a0c58..0x36a0d72 and 0x36a0eaa..0x36a0fd6.
    /// Both #115 readers divide before checking the rate span and use the
    /// upper endpoint of the selected segment when its arithmetic fails.
    #[inline]
    pub fn evaluate_scaled(&self, util_scaled: u64) -> u64 {
        #[inline(always)]
        fn segment(offset: u64, width: u64, start: u64, end: u64) -> Option<u64> {
            let scale = u128::from(BOLE_SCALE);
            let fraction = (u128::from(offset) * scale).checked_div(u128::from(width))?;
            let span = end.checked_sub(start)?;
            let fraction = u64::try_from(fraction).ok()?;
            let increment = u64::try_from(u128::from(fraction) * u128::from(span) / scale).ok()?;
            start.checked_add(increment)
        }

        let mid = self.kink_rate;
        let kink = self.optimal_utilization;
        let upper = self.max_rate;
        // The hints reproduce the branch layout at 0x36a0c6c and 0x36a0f1d.
        // They make no assumption about the input distribution for correctness.
        if util_scaled == kink {
            std::hint::cold_path();
            return mid;
        }
        if util_scaled < kink {
            if let Some(rate) = segment(util_scaled, kink, self.base_rate, mid) {
                rate
            } else {
                std::hint::cold_path();
                mid
            }
        } else {
            if kink >= BOLE_SCALE {
                return upper;
            }
            if let Some(rate) = segment(util_scaled - kink, BOLE_SCALE - kink, mid, upper) {
                rate
            } else {
                std::hint::cold_path();
                upper
            }
        }
    }
}

/// Logical fields projected from a [`ReserveRecord`]. The millisecond view
/// drops the raw time words, including the sub-millisecond part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoleReserve {
    /// Offset `0x10`: spot oracle price used for leg valuation.
    pub oracle_px: u64,
    /// Offset `0x18`: unborrowed pool cash balance (wei).
    pub pool_cash_wei: u64,
    /// Offset `0x20`: realized protocol fee balance already swept (wei).
    pub realized_protocol_fee_wei: u64,
    /// Offset `0x28`: accrued protocol fee pending cash sweep (wei).
    pub pending_protocol_fee_wei: u64,
    /// Offset `0x40`: total outstanding borrow basis shares.
    pub total_borrow_shares: u64,
    /// Offset `0x58`: cumulative borrow index (scaled by [`BOLE_SCALE`]).
    pub borrow_index: u64,
    /// Offset `0x60`: total outstanding supply basis shares.
    pub total_supply_shares: u64,
    /// Offset `0x78`: cumulative supply index (scaled by [`BOLE_SCALE`]).
    pub supply_index: u64,
    /// Offsets `0x80..0xa0`: kinked piecewise-linear yearly borrow rate curve.
    pub rate_curve: YearlyRateCurve,
    /// Millisecond projection of the three words at `0xa0..0xac`.
    pub last_accrual_ms: u64,
}

#[inline(always)]
fn shares_to_wei(shares: u64, index: u64, round_up: bool) -> Result<u64, BoleMathError> {
    let scale = BOLE_SCALE as u128;
    let product = u128::from(shares) * u128::from(index);
    let quotient = if round_up {
        product.div_ceil(scale)
    } else {
        product / scale
    };
    let output = u64::try_from(quotient).map_err(|_| BoleMathError::Overflow)?;
    if shares == 0 && output != 0 {
        return Err(BoleMathError::ZeroInputNonZeroOutput);
    }
    Ok(output)
}

/// Exact `ceil(shares * index / BOLE_SCALE)` conversion used for borrow legs
/// (`0x369ff1e..0x369ff90`, `0x36a004e..0x36a00bf`, `0x36a027e..0x36a02f0`).
#[inline(always)]
pub fn shares_to_wei_ceil(shares: u64, index: u64) -> Result<u64, BoleMathError> {
    shares_to_wei(shares, index, true)
}

/// Exact `floor(shares * index / BOLE_SCALE)` conversion used for supply legs
/// (`0x369ff92..0x369ffc8`, `0x36a00c2..0x36a00f2`, `0x36a0301..0x36a033f`).
#[inline(always)]
pub fn shares_to_wei_floor(shares: u64, index: u64) -> Result<u64, BoleMathError> {
    shares_to_wei(shares, index, false)
}

#[inline(always)]
fn scaled_ratio(borrowed: u64, supplied: u64) -> Result<u64, BoleMathError> {
    if supplied == 0 {
        return Ok(0);
    }
    let ratio = (u128::from(borrowed) * u128::from(BOLE_SCALE)) / u128::from(supplied);
    if ratio > u128::from(u64::MAX) {
        Err(BoleMathError::Overflow)
    } else {
        Ok((ratio as u64).min(BOLE_SCALE))
    }
}

impl BoleReserve {
    /// Total borrowed wei rounded UP (`ceil(borrow_shares * borrow_index / 1e14)`).
    pub fn total_borrowed_wei(&self) -> Result<u64, BoleMathError> {
        shares_to_wei_ceil(self.total_borrow_shares, self.borrow_index)
    }

    /// Total supplied wei rounded DOWN (`floor(supply_shares * supply_index / 1e14)`).
    pub fn total_supplied_wei(&self) -> Result<u64, BoleMathError> {
        shares_to_wei_floor(self.total_supply_shares, self.supply_index)
    }

    // At 0x369ffb2 the supply division runs even on a borrow error.
    // The combined error branch at 0x369ffce prefers the borrow error.
    #[inline(always)]
    fn paired_wei(&self) -> Result<(u64, u64), BoleMathError> {
        let borrowed = self.total_borrowed_wei();
        let supplied = self.total_supplied_wei();
        Ok((borrowed?, supplied?))
    }

    /// Exact reconstruction of `0x369ff10..0x36a003e` (`302 B`):
    /// utilization scaled by [`BOLE_SCALE`] (`0..=BOLE_SCALE`), returning `0`
    /// when `total_supplied_wei == 0` and clamping at `BOLE_SCALE`.
    pub fn utilization_scaled(&self) -> Result<u64, BoleMathError> {
        let (borrow_wei, supply_wei) = self.paired_wei()?;
        scaled_ratio(borrow_wei, supply_wei)
    }

    /// Exact reconstruction of `0x36a08b0..0x36a09e8` (`312 B`):
    /// utilization in basis points (`0..=10_000`), computed as
    /// `utilization_scaled() / 10^10`.
    pub fn utilization_bps(&self) -> Result<u64, BoleMathError> {
        Ok(self.utilization_scaled()? / BOLE_BPS_DIVISOR)
    }

    /// Exact reconstruction of `0x36a09f0..0x36a0b25` (`309 B`):
    /// utilization as `f64` (`0.0..=1.0`), dividing `utilization_scaled()` by
    /// `1e14` (`.rodata 0x459378`).
    pub fn utilization_f64(&self) -> Result<f64, BoleMathError> {
        Ok(self.utilization_scaled()? as f64 / (BOLE_SCALE as f64))
    }

    /// Exact reconstruction of `0x36a0b30..0x36a0d72` (`578 B`):
    /// yearly borrow rate in basis points (`rate_scaled / 10^10`).
    /// Falls back to `util = 0` on utilization calculation error, matching
    /// `0x36a0bd5..0x36a0c4a`.
    pub fn yearly_borrow_rate_bps(&self) -> u64 {
        let util = self.utilization_scaled().unwrap_or(0);
        self.rate_curve.evaluate_scaled(util) / BOLE_BPS_DIVISOR
    }

    /// Exact reconstruction of `0x36a0d80..0x36a0fd6` (`598 B`):
    /// yearly borrow rate as `f64` (`rate_scaled as f64 / 1e14`).
    pub fn yearly_borrow_rate_f64(&self) -> f64 {
        let util = self.utilization_scaled().unwrap_or(0);
        self.rate_curve.evaluate_scaled(util) as f64 / (BOLE_SCALE as f64)
    }

    /// Exact reconstruction of `0x36a0040..0x36a01f9` (`441 B`):
    /// checks pool solvency (`pool_cash + borrow_wei >= supply_wei + pending_fee`),
    /// returning [`BoleMathError::Insolvency`] (`0x10`) if insolvent, or total
    /// protocol equity (`realized_fee + pending_fee + surplus`, saturating on
    /// `u64` add overflow after logging, matching `0x36a0131..0x36a01f7`).
    pub fn protocol_equity_and_solvency_check(&self) -> Result<u64, BoleMathError> {
        self.protocol_equity_with_report(|| {})
    }

    /// Calls `report` once for each overflowing addition, in evaluation order.
    /// The four branches in #115 call 0x4524e40 with the same location.
    /// Share conversion errors precede any reports. Insolvency skips both fee sums.
    pub fn protocol_equity_with_report(
        &self,
        mut report: impl FnMut(),
    ) -> Result<u64, BoleMathError> {
        let (borrow_wei, supply_wei) = self.paired_wei()?;
        let mut add = |left: u64, right: u64| {
            left.checked_add(right).unwrap_or_else(|| {
                report();
                left.saturating_add(right)
            })
        };
        let assets = add(self.pool_cash_wei, borrow_wei);
        let liabilities = add(self.pending_protocol_fee_wei, supply_wei);
        let surplus = assets
            .checked_sub(liabilities)
            .ok_or(BoleMathError::Insolvency)?;
        let fees = add(
            self.realized_protocol_fee_wei,
            self.pending_protocol_fee_wei,
        );
        Ok(add(fees, surplus))
    }

    /// Sweeps `min(pool_cash_wei, pending_protocol_fee_wei)` into
    /// `realized_protocol_fee_wei` (saturating on overflow), matching
    /// `0x36a0237..0x36a026b`.
    pub fn sweep_pending_protocol_fees(&mut self) -> u64 {
        let settled = self.pool_cash_wei.min(self.pending_protocol_fee_wei);
        self.pool_cash_wei -= settled;
        self.pending_protocol_fee_wei -= settled;
        self.realized_protocol_fee_wei = self.realized_protocol_fee_wei.saturating_add(settled);
        settled
    }

    /// Millisecond-only adapter. Use [`ReserveRecord::accrue_interest`] when
    /// the original clock words are available. An identical timestamp still
    /// sweeps pending fees, but does not advance the indices.
    pub fn accrue_interest(&mut self, cur_time_ms: u64, protocol_fee_rate_scaled: u64) -> bool {
        self.apply_interest(
            cur_time_ms,
            protocol_fee_rate_scaled,
            cur_time_ms == self.last_accrual_ms,
        )
        .indices_updated
    }

    fn apply_interest(&mut self, now_ms: u64, fee_rate: u64, same_time: bool) -> Accrual {
        let mut outcome = Accrual::default();
        if !same_time {
            let Some(fee) = self.advance_indices(now_ms, fee_rate) else {
                return outcome;
            };
            outcome.indices_updated = true;
            let pending = self.pending_protocol_fee_wei;
            outcome.pending_overflow = pending.checked_add(fee).is_none();
            self.pending_protocol_fee_wei = pending.saturating_add(fee);
        }
        let paid = self.realized_protocol_fee_wei;
        let moved = self.sweep_pending_protocol_fees();
        outcome.paid_overflow = paid.checked_add(moved).is_none();
        outcome
    }

    // 0x36a0270..0x36a080e. No row mutation until both additions succeed.
    fn advance_indices(&mut self, cur_time_ms: u64, protocol_fee_rate_scaled: u64) -> Option<u64> {
        let util = self.utilization_scaled().ok()?;
        let yearly_rate = self.rate_curve.evaluate_scaled(util);
        let dt_ms = cur_time_ms.checked_sub(self.last_accrual_ms)?;
        // 0x36a062e..0x36a063b: reject elapsed duration > 1 Julian year (0x758fac300 ms).
        if dt_ms > BOLE_YEAR_MS {
            return None;
        }

        let scale = BOLE_SCALE as u128;
        // period_rate = floor(dt_ms * yearly_rate / BOLE_YEAR_MS)
        let period_rate = ((dt_ms as u128) * (yearly_rate as u128)) / (BOLE_YEAR_MS as u128);
        // borrow_index_delta = floor(period_rate * borrow_index / 1e14)
        let borrow_delta_num = period_rate * (self.borrow_index as u128);
        if borrow_delta_num / scale > u64::MAX as u128 {
            return None;
        }
        let borrow_index_delta = (borrow_delta_num / scale) as u64;

        // share_ratio = floor(total_borrow_shares * 1e14 / total_supply_shares), or 0 if supply == 0
        let share_ratio: u128 = if self.total_supply_shares == 0 {
            0
        } else {
            let r =
                ((self.total_borrow_shares as u128) * scale) / (self.total_supply_shares as u128);
            if r > u64::MAX as u128 {
                return None;
            }
            r
        };

        // gross_supply_delta = floor(borrow_index_delta * share_ratio / 1e14)
        let gross_supply_num = (borrow_index_delta as u128) * share_ratio;
        if gross_supply_num / scale > u64::MAX as u128 {
            return None;
        }
        let gross_supply_delta = (gross_supply_num / scale) as u64;

        // protocol_fee_delta = floor(gross_supply_delta * protocol_fee_rate / 1e14)
        let fee_delta_num = (gross_supply_delta as u128) * (protocol_fee_rate_scaled as u128);
        if fee_delta_num / scale > u64::MAX as u128 {
            return None;
        }
        let protocol_fee_delta = (fee_delta_num / scale) as u64;

        // protocol_fee_wei = floor(protocol_fee_delta * total_supply_shares / 1e14)
        let fee_wei_num = (protocol_fee_delta as u128) * (self.total_supply_shares as u128);
        if fee_wei_num / scale > u64::MAX as u128 {
            return None;
        }
        let protocol_fee_wei = (fee_wei_num / scale) as u64;
        if self.total_supply_shares == 0 && protocol_fee_wei != 0 {
            return None;
        }

        let net_supply_delta = gross_supply_delta.checked_sub(protocol_fee_delta)?;
        let new_borrow_index = self.borrow_index.checked_add(borrow_index_delta)?;
        let new_supply_index = self.supply_index.checked_add(net_supply_delta)?;

        self.last_accrual_ms = cur_time_ms;
        self.borrow_index = new_borrow_index;
        self.supply_index = new_supply_index;
        Some(protocol_fee_wei)
    }

    /// Additional borrowable or withdrawable wei at the requested utilization.
    /// The target is a scaled fraction and is not clamped to 100%.
    pub fn max_delta_wei_for_target_utilization(
        &self,
        is_borrow: bool,
        target_util_scaled: u64,
    ) -> Result<u64, BoleMathError> {
        liquidity_bound(
            self.total_borrow_shares,
            self.borrow_index,
            self.total_supply_shares,
            self.supply_index,
            is_borrow,
            target_util_scaled,
        )
    }
}

// 0x36a1153, 0x36a11b4 and 0x36a1224 divide by a variable index or rate.
#[inline(always)]
fn divide_scaled(input: u64, divisor: u64, round_up: bool) -> Result<u64, BoleMathError> {
    if divisor == 0 {
        return Err(BoleMathError::DivisionByZero);
    }
    let product = u128::from(input) * u128::from(BOLE_SCALE);
    let divisor = u128::from(divisor);
    let quotient = if round_up {
        product.div_ceil(divisor)
    } else {
        product / divisor
    };
    let output = u64::try_from(quotient).map_err(|_| BoleMathError::Overflow)?;
    if input == 0 && output != 0 {
        return Err(BoleMathError::ZeroInputNonZeroOutput);
    }
    Ok(output)
}

#[inline(always)]
fn liquidity_bound(
    borrow_shares: u64,
    borrow_index: u64,
    supply_shares: u64,
    supply_index: u64,
    is_borrow: bool,
    target: u64,
) -> Result<u64, BoleMathError> {
    // Both conversions run before the combined error test at 0x36a10be.
    let borrowed = shares_to_wei_ceil(borrow_shares, borrow_index);
    let supplied = shares_to_wei_floor(supply_shares, supply_index);
    let (borrowed, supplied) = (borrowed?, supplied?);
    let (shares, index) = if is_borrow {
        let ceiling = shares_to_wei_floor(supplied, target)?;
        let limit = divide_scaled(ceiling, borrow_index, false)?;
        (limit.saturating_sub(borrow_shares), borrow_index)
    } else {
        let minimum = divide_scaled(borrowed, target, true)?;
        let required = divide_scaled(minimum, supply_index, true)?;
        (supply_shares.saturating_sub(required), supply_index)
    };
    // The branches join at 0x36a12a6 before rounding down the delta.
    let wei = u128::from(shares) * u128::from(index) / u128::from(BOLE_SCALE);
    u64::try_from(wei).map_err(|_| BoleMathError::Overflow)
}

/// Checks a user's single borrow/supply leg against `min_leg_wei` (anchored to
/// `0x36939f0..0x3693bc1`, where `min_leg_wei` is computed from `BOLE_MIN_LEG_NTL`
/// = `0x5f5e100` = `$100`). Zero wei is always allowed; non-zero wei strictly
/// below `min_leg_wei` returns [`BoleMathError::BelowMinNotional`] (`0x07`).
pub fn check_user_leg_min_wei(
    user_shares: u64,
    index: u64,
    is_borrow: bool,
    min_leg_wei: u64,
) -> Result<(), BoleMathError> {
    let user_wei = if is_borrow {
        shares_to_wei_ceil(user_shares, index)?
    } else {
        shares_to_wei_floor(user_shares, index)?
    };
    if user_wei == 0 {
        return Ok(());
    }
    if min_leg_wei > user_wei {
        return Err(BoleMathError::BelowMinNotional);
    }
    Ok(())
}

/// Observations from the two overflow notifications at 0x36a088f and
/// 0x36a07ce. The native writer has no result tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Accrual {
    pub indices_updated: bool,
    pub pending_overflow: bool,
    pub paid_overflow: bool,
}

/// The 0xb0-byte reserve value within a keyed 0xb8-byte row. Uninterpreted
/// fields and padding survive a write. Offsets are relative to the pointer
/// passed to 0x36a0200, excluding the key.
#[derive(Clone, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct ReserveRecord(pub [u8; 0xb0]);

pub(crate) fn clock_millis([date, seconds, nanos]: [u32; 3]) -> u64 {
    l1_shared::nonce_set::clock_to_unix_millis(
        (date as i32) >> 13,
        (date >> 4) & 511,
        seconds,
        nanos,
    )
}

impl ReserveRecord {
    pub fn time_words(&self) -> [u32; 3] {
        std::array::from_fn(|i| {
            let at = 0xa0 + 4 * i;
            u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap())
        })
    }

    #[inline(always)]
    pub(crate) fn word(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
    }

    #[inline(always)]
    fn rate_curve(&self) -> YearlyRateCurve {
        YearlyRateCurve {
            kink_rate: self.word(0x90),
            optimal_utilization: self.word(0x98),
            base_rate: self.word(0x80),
            max_rate: self.word(0x88),
        }
    }

    #[inline(always)]
    fn utilization(&self) -> Result<u64, BoleMathError> {
        let borrow = shares_to_wei_ceil(self.word(0x40), self.word(0x58));
        let supply = shares_to_wei_floor(self.word(0x60), self.word(0x78));
        scaled_ratio(borrow?, supply?)
    }

    // The rate readers use eight words of the record. They never convert
    // its packed clock or consult balances and fees.
    #[inline(always)]
    fn yearly_rate(&self) -> u64 {
        let utilization = self.utilization().unwrap_or(0);
        self.rate_curve().evaluate_scaled(utilization)
    }

    /// The four-word liquidity reader at 0x36a0fe0. No clock or price lookup.
    #[inline]
    pub fn max_delta_wei_for_target_utilization(
        &self,
        is_borrow: bool,
        target_util_scaled: u64,
    ) -> Result<u64, BoleMathError> {
        liquidity_bound(
            self.word(0x40),
            self.word(0x58),
            self.word(0x60),
            self.word(0x78),
            is_borrow,
            target_util_scaled,
        )
    }

    /// Cash and optional utilization caps at 0x2c6374d and five other sites.
    /// The cash pointer and the record passed to 0x36a0fe0 are independent
    /// inputs here. An enabled bound is checked even for a zero candidate.
    pub fn cap_outflow_wei(
        &self,
        candidate: u64,
        is_borrow: bool,
        utilization: Option<(&ReserveRecord, u64)>,
    ) -> Result<u64, BoleMathError> {
        let cash_limited = candidate.min(self.word(0x18));
        match utilization {
            None => Ok(cash_limited),
            Some((reserve, target)) => {
                let bound = reserve.max_delta_wei_for_target_utilization(is_borrow, target)?;
                Ok(cash_limited.min(bound))
            }
        }
    }

    /// Direct record reader at 0x36a0b30, truncated to whole basis points.
    pub fn yearly_borrow_rate_bps(&self) -> u64 {
        self.yearly_rate() / BOLE_BPS_DIVISOR
    }

    /// Direct record reader at 0x36a0d80, including the final binary64 division.
    pub fn yearly_borrow_rate_f64(&self) -> f64 {
        self.yearly_rate() as f64 / BOLE_SCALE as f64
    }

    #[inline]
    pub fn state(&self) -> BoleReserve {
        BoleReserve {
            oracle_px: self.word(0x10),
            pool_cash_wei: self.word(0x18),
            realized_protocol_fee_wei: self.word(0x20),
            pending_protocol_fee_wei: self.word(0x28),
            total_borrow_shares: self.word(0x40),
            borrow_index: self.word(0x58),
            total_supply_shares: self.word(0x60),
            supply_index: self.word(0x78),
            rate_curve: self.rate_curve(),
            last_accrual_ms: clock_millis(self.time_words()),
        }
    }

    /// The fast path at 0x36a020e compares all three words before rounding.
    /// Distinct clocks in the same millisecond still pass through every guard.
    pub fn accrue_interest(&mut self, now: [u32; 3], fee_rate: u64) -> Accrual {
        let same_time = now == self.time_words();
        let mut state = self.state();
        let outcome = state.apply_interest(clock_millis(now), fee_rate, same_time);
        if outcome.indices_updated {
            for (dst, word) in self.0[0xa0..0xac].chunks_exact_mut(4).zip(now) {
                dst.copy_from_slice(&word.to_le_bytes());
            }
            self.0[0x78..0x80].copy_from_slice(&state.supply_index.to_le_bytes());
            self.0[0x58..0x60].copy_from_slice(&state.borrow_index.to_le_bytes());
        }
        if same_time || outcome.indices_updated {
            self.0[0x18..0x20].copy_from_slice(&state.pool_cash_wei.to_le_bytes());
            self.0[0x28..0x30].copy_from_slice(&state.pending_protocol_fee_wei.to_le_bytes());
            self.0[0x20..0x28].copy_from_slice(&state.realized_protocol_fee_wei.to_le_bytes());
        }
        outcome
    }
}
