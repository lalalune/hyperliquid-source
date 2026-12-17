//! Display row built by #115 0x514d080 (`info_server/src/f_types/position.rs`).
use std::collections::BTreeMap;
use std::ops::Bound;

/// Maximum leverage when no tier starts at or below the notional.
pub const DEFAULT_MAX_LEVERAGE: u8 = 50;
const USD: f64 = 1e6;

/// Words the builder reads. `entry` is the total entry notional, not a price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowInput {
    pub size: i64,
    pub mark: u64,
    pub entry: u64,
    /// Leverage tag 1 takes its margin from `raw_usd`.
    pub isolated: bool,
    pub leverage: u32,
    pub raw_usd: i64,
}

/// Values that do not depend on asset metadata or the liquidation scan.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RowValues {
    pub position_value: f64,
    pub unrealized_pnl: f64,
    pub return_on_equity: f64,
    pub margin_used: f64,
    /// Overflow reports issued before the row was returned.
    pub overflow_reports: u8,
}

/// Inputs on which the node panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowPanic {
    MarkOrNotional,
    EntryTooLarge,
}

fn reported(value: Option<i64>, saturated: i64, reports: &mut u8) -> i64 {
    value.unwrap_or_else(|| {
        *reports += 1;
        saturated
    })
}

impl RowInput {
    /// Isolated margin saturates after an overflow report. The node guards the profit
    /// the same way, though same-signed operands cannot overflow there. The leveraged
    /// profit behind return on equity saturates silently. A zero leverage is not a
    /// constructible node value, so it yields `None`.
    pub fn values(self) -> Option<Result<RowValues, RowPanic>> {
        let leverage = u64::from(self.leverage);
        let Some(notional) = i64::try_from(self.mark)
            .ok()
            .and_then(|mark| mark.checked_mul(self.size))
        else {
            return Some(Err(RowPanic::MarkOrNotional));
        };
        let mut reports = 0;
        let pnl = if self.size == 0 || self.entry == 0 {
            0
        } else {
            let Ok(entry) = i64::try_from(self.entry) else {
                return Some(Err(RowPanic::EntryTooLarge));
            };
            let cost = if self.size > 0 { entry } else { -entry };
            reported(notional.checked_sub(cost), notional.saturating_sub(cost), &mut reports)
        };
        let initial = notional.unsigned_abs().checked_div(leverage)?;
        let margin = if self.isolated {
            let raw = self.raw_usd;
            reported(notional.checked_add(raw), notional.saturating_add(raw), &mut reports).max(0)
                as u64
        } else {
            initial
        };
        let return_on_equity = if self.entry == 0 {
            0.0
        } else {
            pnl.saturating_mul(i64::from(self.leverage)) as f64 / self.entry as f64
        };
        Some(Ok(RowValues {
            position_value: notional.unsigned_abs() as f64 / USD,
            unrealized_pnl: pnl as f64 / USD,
            return_on_equity,
            margin_used: margin as f64 / USD,
            overflow_reports: reports,
        }))
    }

    /// Leverage byte of the last tier whose lower bound does not exceed the notional.
    /// A product of `i64::MAX` or more, or one that overflows, selects the last tier.
    pub fn max_leverage(self, tiers: &BTreeMap<u64, u8>) -> u8 {
        let upper = match self.mark.checked_mul(self.size.unsigned_abs()) {
            Some(notional) if notional < i64::MAX as u64 => Bound::Included(notional),
            _ => Bound::Unbounded,
        };
        tiers
            .range((Bound::Unbounded, upper))
            .next_back()
            .map_or(DEFAULT_MAX_LEVERAGE, |(_, leverage)| *leverage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: RowInput = RowInput {
        size: 2,
        mark: 3_000_000,
        entry: 5_000_000,
        isolated: false,
        leverage: 10,
        raw_usd: -4_000_000,
    };

    fn values(input: RowInput) -> RowValues {
        input.values().unwrap().unwrap()
    }

    #[test]
    fn signs_and_margin_modes() {
        let row = values(LONG);
        assert_eq!((row.position_value, row.unrealized_pnl), (6.0, 1.0));
        assert_eq!((row.return_on_equity, row.margin_used), (2.0, 0.6));
        let short = values(RowInput { size: -2, ..LONG });
        assert_eq!((short.position_value, short.unrealized_pnl), (6.0, -1.0));
        assert_eq!(values(RowInput { isolated: true, ..LONG }).margin_used, 2.0);
        let spent = RowInput { isolated: true, raw_usd: -7_000_000, ..LONG };
        assert_eq!(values(spent).margin_used, 0.0);
        assert_eq!(RowInput { leverage: 0, ..LONG }.values(), None);
    }

    #[test]
    fn flat_and_zero_entry_rows() {
        let flat = values(RowInput { size: 0, entry: u64::MAX, ..LONG });
        assert_eq!((flat.unrealized_pnl, flat.return_on_equity), (0.0, 0.0));
        let free = values(RowInput { entry: 0, ..LONG });
        assert_eq!((free.unrealized_pnl, free.return_on_equity), (0.0, 0.0));
    }

    #[test]
    fn overflow_saturates_or_panics() {
        // Entry cost has the notional's sign, so the profit itself cannot overflow.
        let wide = RowInput { size: -2, mark: 1 << 62, entry: i64::MAX as u64, ..LONG };
        let row = values(wide);
        assert_eq!((row.overflow_reports, row.unrealized_pnl), (0, -1.0 / USD));
        let gain = values(RowInput { size: 1, mark: i64::MAX as u64, entry: 2, ..LONG });
        assert_eq!(gain.return_on_equity, i64::MAX as f64 / 2.0);
        assert_eq!(gain.overflow_reports, 0);
        let credit = RowInput { size: 1, mark: i64::MAX as u64, isolated: true, raw_usd: 1, ..LONG };
        let row = values(credit);
        assert_eq!((row.overflow_reports, row.margin_used), (1, i64::MAX as f64 / USD));
        let panic = |input: RowInput| input.values().unwrap().unwrap_err();
        assert_eq!(panic(RowInput { size: 2, ..wide }), RowPanic::MarkOrNotional);
        assert_eq!(panic(RowInput { mark: 1 << 63, size: 0, ..LONG }), RowPanic::MarkOrNotional);
        assert_eq!(panic(RowInput { entry: 1 << 63, ..LONG }), RowPanic::EntryTooLarge);
    }

    #[test]
    fn tier_bounds() {
        let tiers = BTreeMap::from([(6_000_000, 20), (u64::MAX, 3)]);
        let at = |size, mark| RowInput { size, mark, ..LONG }.max_leverage(&tiers);
        assert_eq!(at(1, 5_999_999), DEFAULT_MAX_LEVERAGE);
        assert_eq!(at(-2, 3_000_000), 20);
        assert_eq!(at(1, i64::MAX as u64 - 1), 20);
        assert_eq!(at(1, i64::MAX as u64), 3);
        assert_eq!(at(i64::MIN, 2), 3);
        assert_eq!(LONG.max_leverage(&BTreeMap::new()), DEFAULT_MAX_LEVERAGE);
    }
}
