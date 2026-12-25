//! Exchange 0x5588a28 through 0x447c421, 0x3bebBAF and mode four of 0x448b800.
//! Input positions must follow the selected account's native iteration order.
use crate::{row_balance, transfer::Account};
use std::num::{NonZeroU32, NonZeroU8};

#[derive(Clone, Copy)]
pub struct Position {
    pub asset: u64,
    pub mode: u32,
    pub leverage: NonZeroU32,
    pub size: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Totals {
    pub value: i64,
    pub used: u64,
    pub gross: u64,
    pub other: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    OracleBounds(usize),
    InvalidProduct,
    Conversion(row_balance::Deduction),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Overflow {
    Value,
    Used,
    Gross,
    Subtract(row_balance::Deduction),
}

/// Oracle words are projected from +0x20 of each 96-byte row.
pub fn fold(
    balance: i64,
    positions: impl IntoIterator<Item = Position>,
    prices: &[u64],
    cap: NonZeroU8,
    mut report: impl FnMut(Overflow),
) -> Result<Totals, Stop> {
    let mut total = Totals {
        value: balance,
        used: 0,
        gross: 0,
        other: balance,
    };
    for position in positions {
        if position.mode != 0 {
            continue;
        }
        let index = (position.asset % 10_000) as usize;
        let price = *prices.get(index).ok_or(Stop::OracleBounds(index))?;
        let value = i64::try_from(price)
            .ok()
            .and_then(|p| p.checked_mul(position.size))
            .ok_or(Stop::InvalidProduct)?;
        let gross = value.unsigned_abs();
        let divisor = position.leverage.get().min(u32::from(cap.get()));
        let used = gross / u64::from(divisor);
        total.value = total.value.checked_add(value).unwrap_or_else(|| {
            report(Overflow::Value);
            total.value.saturating_add(value)
        });
        total.used = total.used.checked_add(used).unwrap_or_else(|| {
            report(Overflow::Used);
            u64::MAX
        });
        total.gross = total.gross.checked_add(gross).unwrap_or_else(|| {
            report(Overflow::Gross);
            u64::MAX
        });
    }
    Ok(total)
}

/// The mode-four reader consumes only the first two totals. A stopped fold
/// must not run the reserve lookup, even when the balance would clamp to zero.
pub fn source(
    key: &Account,
    balance: i64,
    positions: impl IntoIterator<Item = Position>,
    prices: &[u64],
    cap: NonZeroU8,
    reserve: impl FnOnce(&Account) -> Option<u64>,
    mut report: impl FnMut(Overflow),
) -> Result<i64, Stop> {
    let totals = fold(balance, positions, prices, cap, &mut report)?;
    row_balance::source(
        key,
        cap.get(),
        |_, _, _| (totals.value, totals.used),
        reserve,
        |kind| report(Overflow::Subtract(kind)),
    )
    .map_err(Stop::Conversion)
}
