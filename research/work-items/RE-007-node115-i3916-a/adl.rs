// SPDX-License-Identifier: MIT
//! One outer position of the #115 ADL consumer. Last element is rightmost.
#[derive(Debug, PartialEq)]
pub enum Stop {
    Closed,
    Exhausted,
    First,
    Second,
    Notional,
}

#[derive(Debug, PartialEq)]
pub struct Event {
    pub sequence: u64,
    pub participants: [(usize, i64); 2],
    pub lots: u64,
    pub notional: u64,
}

pub struct Sweep {
    pub residual: i64,
    pub ranked: Vec<usize>,
    pub sequence: u64,
    pub events: Vec<Event>,
}

impl Sweep {
    // Account 0 denotes the outer row. Resolve candidate sizes at use time.
    // The callback returns the helper's result discriminant. Errors are cut points.
    pub fn consume(
        &mut self,
        price: u64,
        outer_first: bool,
        mode: u8,
        mut size: impl FnMut(usize) -> Option<i64>,
        mut update: impl FnMut(usize, u64, i64) -> u16,
    ) -> Stop {
        while self.residual != 0 {
            let Some(&id) = self.ranked.last() else {
                return Stop::Exhausted;
            };
            let other = size(id).unwrap_or_default();
            let delta = if other.unsigned_abs() <= self.residual.unsigned_abs() {
                self.ranked.pop();
                if other == 0 {
                    continue;
                }
                other
            } else {
                self.residual.saturating_neg()
            };
            let sequence = self.sequence;
            self.sequence = sequence.saturating_add(1);
            if mode == 1 {
                if update(0, price, delta) != 0x1a2 {
                    return Stop::First;
                }
                if update(id, price, delta.saturating_neg()) != 0x1a2 {
                    return Stop::Second;
                }
            }
            let lots = delta.unsigned_abs();
            let Some(notional) = lots.checked_mul(price).filter(|&n| n < i64::MAX as u64) else {
                return Stop::Notional;
            };
            let mut participants = [(0, self.residual), (id, other)];
            if !outer_first {
                participants.reverse()
            }
            self.events.push(Event {
                sequence,
                participants,
                lots,
                notional,
            });
            self.residual = self.residual.saturating_add(delta);
        }
        Stop::Closed
    }
}

#[cfg(test)]
mod integration {
    use super::*;
    use clearinghouse::oracle_close::{position_apply_trade, PerpPosition};

    #[test]
    fn cross_positions_reuse_rightmost() {
        let mut accounts = [7, -8, -3].map(|szi: i64| PerpPosition {
            szi,
            leverage: 5,
            entry_ntl: 10 * szi.unsigned_abs(),
            funding_c: 2,
            ..Default::default()
        });
        let mut cash = [100; 3];
        let mut s = Sweep {
            residual: 7,
            ranked: vec![1, 2],
            sequence: 4,
            events: vec![],
        };
        let mut diagnostics = Vec::new();
        let sizes = accounts.clone().map(|a| a.szi);
        let result = s.consume(
            12,
            true,
            1,
            |id| Some(sizes[id]),
            |id, px, d| {
                cash[id] = position_apply_trade(
                    &mut accounts[id],
                    px,
                    d,
                    cash[id],
                    0,
                    12,
                    &mut diagnostics,
                )
                .unwrap();
                0x1a2
            },
        );
        assert_eq!(result, Stop::Closed);
        assert_eq!(s.ranked, [1]);
        assert_eq!(
            accounts.map(|a| (a.szi, a.entry_ntl, a.funding_c)),
            [(0, 70, 0), (-4, 80, 0), (0, 30, 0)]
        );
        assert_eq!(cash, [184, 52, 64]);
        assert_eq!(s.events[1].participants, [(0, 4), (1, -8)]);
        assert_eq!(s.events.iter().map(|e| e.notional).sum::<u64>(), 84);
    }
}
