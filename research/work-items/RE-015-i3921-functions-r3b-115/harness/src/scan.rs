//! Liquidation price of one position: the first margin tier whose price is inside its own bounds (0x2f063f0).
use crate::defaults::ACCOUNT;
use l1::{margin::*, scan::*, *};
use std::iter::once;
use std::panic::Location;

pub struct Row<'a> {
    upper: Option<u64>,
    tier: &'a Tier,
    lower: u64,
}

/// Every tier with its own lower bound and the lower bound of the next one.
fn rows<'a>(tiers: &'a L1Map<u64, Tier>) -> impl Iterator<Item = Row<'a>> {
    tiers
        .entries()
        .map(|(k, v)| (*k, v))
        .zip(tiers.entries().map(|(k, _)| k).skip(1).map(|k| Some(*k)).chain(once(None)))
        .map(|((lower, tier), upper)| Row { upper, tier, lower })
}

/// Sum and difference that report an overflow and saturate. Both name one location, as the node does (l1/src/qtys/impl_ntl.rs:70:1).
macro_rules! reported {
    ($($name:ident $checked:ident $saturating:ident)*) => {$(
        fn $name(a: Signed, b: Signed) -> Signed {
            match a.0.$checked(b.0) {
                Some(x) => Signed(x),
                None => {
                    overflow_event(None, Location::caller());
                    Signed(a.0.$saturating(b.0))
                }
            }
        }
    )*};
}
reported!(plus checked_add saturating_add minus checked_sub saturating_sub);

#[inline(never)]
pub fn liquidation_price(position: &Position, asset: u64, user: &Address, venue: &Venue, extra: Signed, notional: Signed) -> Option<f64> {
    let size = position.size;
    let leverage = position.leverage[0];
    let table = venue.margin_table(position.words[4] as u32);
    let rows: Vec<Row> = rows(table.tiers).collect();
    let maintenance = table.maintenance(Unsigned(notional.0.unsigned_abs()));
    let account = venue.accounts.get(user).unwrap_or(&ACCOUNT);
    let isolated = if leverage == 0 { None } else { Some(asset) };
    let available = account.available(isolated, Requirement::Maintenance, &venue.oracle, venue);
    let base = plus(plus(available, extra), maintenance.signed());
    for row in rows {
        let side = if size <= 0 { -1.0 } else { 1.0 };
        let units = match size.unsigned_abs() {
            0 => 0.0,
            size => {
                let decimals = l1_decimals(venue, asset);
                l1_units(size, decimals)
            }
        };
        let deduction = row.tier.deduction.signed();
        let max_leverage = row.tier.max_leverage;
        let value = minus(plus(base, deduction), notional);
        let slope = (1.0 / (max_leverage as u32 * 2) as f64 - side) * units;
        let price = value.dollars() / slope;
        if price <= 0.0 || price > 1e15 {
            continue;
        }
        let at = units * price;
        if !(at >= Unsigned(row.lower).dollars()) {
            continue;
        }
        if let Some(upper) = row.upper && !(at <= Unsigned(upper).dollars()) {
            continue;
        }
        return Some(price);
    }
    None
}

/// Second user of the collector, so that the scan calls it.
#[inline(never)]
pub fn keep(venue: &Venue) -> usize {
    rows(venue.margin_table(3).tiers).collect::<Vec<_>>().len()
}
