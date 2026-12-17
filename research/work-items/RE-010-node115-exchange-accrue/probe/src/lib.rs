//! RE-010 layout probe for the reserve interest update at #115 0x36a0200.
//! Names and the unread words are assumptions. Offsets and arithmetic are those
//! recorded in ../../RE-010-node115-exchange-transitions/README.md.
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use std::hint::cold_path;

const SCALE: u64 = 100_000_000_000_000;
const YEAR_MS: u64 = 31_557_600_000;

pub enum MathError {
    ZeroInput = 2,
    Overflow = 3,
    DivisionByZero = 6,
}

#[derive(Clone, Copy)]
pub enum Side {
    Supply,
    Borrow,
}

/// The shape of a derived enum iterator, with its unused back index.
struct Sides {
    index: usize,
    back: usize,
}

impl Sides {
    #[inline]
    fn get(&self, index: usize) -> Option<Side> {
        match index {
            0 => Some(Side::Supply),
            1 => Some(Side::Borrow),
            _ => None,
        }
    }
}

impl Iterator for Sides {
    type Item = Side;
    #[inline]
    fn next(&mut self) -> Option<Side> {
        self.nth(0)
    }
    #[inline]
    fn nth(&mut self, skip: usize) -> Option<Side> {
        let index = self.index + skip + 1;
        if index + self.back > 2 {
            self.index = 2;
            None
        } else {
            self.index = index;
            self.get(index - 1)
        }
    }
}

#[repr(C)]
pub struct Total {
    shares: u64,
    unread: [u64; 2],
    index: u64,
}

#[repr(C)]
pub struct YearlyRate {
    base: u64,
    max: u64,
    at_kink: u64,
    kink: u64,
}

#[repr(C)]
pub struct Reserve {
    unread: [u64; 3],
    cash: u64,
    fees: u64,
    pending_fees: u64,
    more: [u64; 2],
    borrow: Total,
    supply: Total,
    rate: YearlyRate,
    updated: NaiveDateTime,
}

/// Stand-in for the reporter behind slot 0x64e4ea8.
#[inline(never)]
#[track_caller]
pub fn report(flag: u64) {
    std::hint::black_box((flag, std::panic::Location::caller()));
}

#[inline(always)]
fn add(left: u64, right: u64) -> u64 {
    left.checked_add(right).unwrap_or_else(|| {
        report(0);
        left.saturating_add(right)
    })
}

#[inline(always)]
fn mul_div(input: u64, by: u64, divisor: u64, up: bool) -> Result<u64, MathError> {
    if divisor == 0 {
        return Err(MathError::DivisionByZero);
    }
    let product = input as u128 * by as u128;
    let divisor = divisor as u128;
    let quotient = if up { product.div_ceil(divisor) } else { product / divisor };
    let out = u64::try_from(quotient).map_err(|_| MathError::Overflow)?;
    if input == 0 && out != 0 {
        return Err(MathError::ZeroInput);
    }
    Ok(out)
}

#[inline(always)]
fn both(
    borrowed: Result<u64, MathError>,
    supplied: Result<u64, MathError>,
) -> Result<(u64, u64), MathError> {
    Ok((borrowed?, supplied?))
}

#[inline(always)]
fn scaled(value: u64, fraction: u64) -> Option<u64> {
    u64::try_from(value as u128 * fraction as u128 / SCALE as u128).ok()
}

/// A conversion apart from `mul_div`. Sharing that one drops the zero test.
#[inline(always)]
fn fee_amount(shares: u64, fraction: u64) -> Option<u64> {
    let out = scaled(shares, fraction)?;
    if shares == 0 && out != 0 {
        return None;
    }
    Some(out)
}

#[inline(always)]
fn ratio(part: u64, whole: u64) -> Option<u64> {
    u64::try_from((part as u128 * SCALE as u128).checked_div(whole as u128)?).ok()
}

#[inline(always)]
fn millis(time: &NaiveDateTime) -> u64 {
    time.and_utc().timestamp_millis().max(0) as u64
}

impl YearlyRate {
    /// The division comes before the span check, and its overflow after it.
    #[inline(always)]
    fn segment(offset: u64, width: u64, start: u64, end: u64) -> Option<u64> {
        let along = ratio(offset, width);
        let span = end.checked_sub(start)?;
        start.checked_add(scaled(span, along?)?)
    }

    #[inline(always)]
    fn at(&self, used: u64) -> u64 {
        let (middle, kink, upper) = (self.at_kink, self.kink, self.max);
        if used == kink {
            return middle;
        }
        if used < kink {
            Self::segment(used, kink, self.base, middle).unwrap_or_else(|| {
                cold_path();
                middle
            })
        } else {
            if kink >= SCALE {
                return upper;
            }
            Self::segment(used - kink, SCALE - kink, middle, upper).unwrap_or_else(|| {
                cold_path();
                upper
            })
        }
    }
}

struct Update {
    borrow_index: u64,
    supply_index: u64,
    fee: u64,
}

impl Reserve {
    #[inline(always)]
    fn used(&self) -> Result<u64, MathError> {
        let borrowed = mul_div(self.borrow.shares, self.borrow.index, SCALE, true);
        let supplied = mul_div(self.supply.shares, self.supply.index, SCALE, false);
        let (borrowed, supplied) = both(borrowed, supplied)?;
        if supplied == 0 {
            return Ok(0);
        }
        let used = ratio(borrowed, supplied).ok_or(MathError::Overflow)?;
        Ok(used.min(SCALE))
    }

    #[inline(always)]
    fn update(&self, now: &NaiveDateTime, fee_rate: u64) -> Option<Update> {
        let yearly = self.rate.at(self.used().ok()?);
        let elapsed = millis(now).checked_sub(millis(&self.updated))?;
        if elapsed > YEAR_MS {
            return None;
        }
        let rate = elapsed as u128 * yearly as u128 / YEAR_MS as u128;
        let interest = u64::try_from(rate * self.borrow.index as u128 / SCALE as u128).ok()?;
        let lent = match self.supply.shares {
            0 => 0,
            shares => ratio(self.borrow.shares, shares)?,
        };
        let earned = scaled(interest, lent)?;
        let cut = scaled(earned, fee_rate)?;
        #[cfg(not(shared))]
        let fee = fee_amount(self.supply.shares, cut)?;
        #[cfg(shared)]
        let fee = mul_div(self.supply.shares, cut, SCALE, false).ok()?;
        let earned = earned.checked_sub(cut)?;
        let borrow_index = self.borrow.index.checked_add(interest);
        let supply_index = self.supply.index.checked_add(earned)?;
        Some(Update { borrow_index: borrow_index?, supply_index, fee })
    }

    #[inline(always)]
    fn total(&mut self, side: Side) -> &mut Total {
        match side {
            Side::Supply => &mut self.supply,
            Side::Borrow => &mut self.borrow,
        }
    }

    #[inline(never)]
    pub fn accrue(&mut self, now: &NaiveDateTime, fee_rate: u64) {
        if self.updated != *now {
            let Some(update) = self.update(now, fee_rate) else {
                return;
            };
            self.updated = *now;
            self.pending_fees = add(self.pending_fees, update.fee);
            for side in (Sides { index: 0, back: 0 }) {
                self.total(side).index = match side {
                    Side::Supply => update.supply_index,
                    Side::Borrow => update.borrow_index,
                };
            }
        }
        let paid = self.cash.min(self.pending_fees);
        self.cash -= paid;
        self.pending_fees -= paid;
        self.fees = add(self.fees, paid);
    }
}
