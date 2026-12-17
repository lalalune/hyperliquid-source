// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 `risk` `UserState::initial_shortfall`
//! (`0x3bebd70..0x3bec0f2`, 898 B), computing `max(0, -total)` across cross and
//! underwater isolated positions with saturating signed arithmetic and event reporting.

use crate::oracle::Oracle;
use crate::qty::{Amount, Signed};
use crate::state::UserState;
use book::{Leverage, Position};

#[inline(always)]
fn shortfall_from_total(total: Signed) -> Signed {
    Signed(if total.0 == i64::MIN {
        i64::MAX
    } else {
        total.0.wrapping_neg().max(0)
    })
}

#[inline(always)]
fn add_isolated_balance(mut value: Signed, raw_usd: i64) -> Signed {
    match value.0.checked_add(raw_usd) {
        Some(v) => value.0 = v,
        None => {
            book::event(0, std::panic::Location::caller());
            value.0 = value.0.saturating_add(raw_usd);
        }
    }
    value
}

impl UserState {
    /// Initial-margin shortfall (`0x3bebd70`, 898 B): starts from cross balance,
    /// adds signed notional minus initial requirement for every cross position,
    /// and includes isolated positions only when their isolated value falls
    /// strictly below their initial requirement.
    #[inline(never)]
    pub fn initial_shortfall(&self, oracle: &Oracle) -> Signed {
        let mut total = self.balance;
        let mut step = |(asset, position): (&u64, &Position)| {
            let mark = oracle.mark(*asset);
            let signed = Signed(
                if (mark as i64) < 0 {
                    None
                } else {
                    (mark as i64).checked_mul(position.size)
                }
                .unwrap(),
            );
            let Leverage { mode, by, raw_usd } = position.leverage;
            let req = Amount(signed.0.unsigned_abs() / u64::from(by.get()));
            let req_i = if mode == 1 {
                let value = add_isolated_balance(signed, raw_usd);
                let req = req.signed();
                if value.0 >= req.0 {
                    return;
                }
                total += value;
                req
            } else {
                total += signed;
                req.signed()
            };
            total -= req_i;
        };
        for entry in self.positions.iter() {
            step(entry);
        }
        shortfall_from_total(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::Row;
    use book::EVENTS;
    use rows::{AssetMap, Positions};
    use std::collections::{BTreeMap, VecDeque};
    use std::num::NonZeroU32;

    fn oracle(marks: &[u64]) -> Oracle {
        Oracle {
            rows: marks
                .iter()
                .map(|&mark| Row {
                    prefix: [0; 4],
                    mark,
                    suffix: [0; 7],
                })
                .collect(),
        }
    }

    fn pos(mode: u32, lev: u32, raw_usd: i64, size: i64) -> Position {
        Position {
            leverage: Leverage {
                mode,
                by: NonZeroU32::new(lev).unwrap(),
                raw_usd,
            },
            size,
            words: [0; 5],
        }
    }

    fn states(balance: i64, entries: &[(u64, Position)]) -> [UserState; 2] {
        let flat = AssetMap::Flat(VecDeque::from(entries.to_vec()));
        let tree = AssetMap::Tree(BTreeMap::from_iter(entries.iter().copied()));
        [flat, tree].map(|m| UserState {
            positions: Positions(m),
            words: [0; 5],
            balance: Signed(balance),
        })
    }

    #[test]
    fn cross_and_underwater_isolated_shortfall_flat_and_tree() {
        // Cross asset 0: mark=100, size=10 -> signed=1000, lev=5 -> req=200 => +800
        // Isolated asset 1 (healthy): mark=100, size=-5 -> signed=-500, raw_usd=700 -> value=200 >= req=100 -> skipped
        // Isolated asset 2 (underwater): mark=100, size=-5 -> signed=-500, raw_usd=520 -> value=20 < req=250 -> +20 - 250 = -230
        // Balance = -700 => total = -700 + 800 - 230 = -130 => shortfall = 130
        let o = oracle(&[100, 100, 100]);
        let entries = [
            (0, pos(0, 5, 0, 10)),
            (10_001, pos(1, 5, 700, -5)),
            (2, pos(1, 2, 520, -5)),
        ];
        for s in states(-700, &entries) {
            assert_eq!(s.initial_shortfall(&o).0, 130);
        }
    }

    #[test]
    fn well_funded_account_has_zero_shortfall() {
        let o = oracle(&[50]);
        for s in states(1_000, &[(0, pos(0, 10, 0, 10))]) {
            assert_eq!(s.initial_shortfall(&o).0, 0);
        }
    }

    #[test]
    fn i64_min_total_saturates_to_i64_max_shortfall() {
        let o = oracle(&[10]);
        for s in states(i64::MIN, &[]) {
            assert_eq!(s.initial_shortfall(&o).0, i64::MAX);
        }
    }

    #[test]
    fn saturating_overflow_reports_event() {
        let o = oracle(&[10]);
        for s in states(i64::MAX, &[(0, pos(0, 2, 0, 1))]) {
            EVENTS.set(0);
            let sf = s.initial_shortfall(&o);
            assert_eq!(sf.0, 0);
            assert_eq!(EVENTS.get(), 1);
        }
    }
}
