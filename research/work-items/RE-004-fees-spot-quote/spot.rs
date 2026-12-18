// SPDX-License-Identifier: MIT
// Node #115, 0x3c16680. Names describe the effects of the request bytes.
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Pricing {
    Standard,
    Fifth,
    Scaled,
}

#[repr(C)]
pub struct Spot<'a> {
    pub multiplier: Option<f64>,
    pub scale: f64,
    pub settle: bool,
    pub pricing: Pricing,
    pub notional: u64,
    pub builder: Option<&'a Builder>,
    pub user: Address,
    pub cross: bool,
    pub mode: u8,
}

impl StakeTracker {
    #[inline(always)]
    fn spot_legs(&self, req: &Spot, rates: [f64; 4]) -> (f64, f64) {
        let rate = if req.cross { rates[2] } else { rates[3] };
        let (first, second) = match req.pricing {
            Pricing::Standard => (0., rate),
            Pricing::Fifth => (0., rate / 5.),
            Pricing::Scaled => {
                let r = rate.max(0.) * req.scale;
                let m = req.multiplier.unwrap_or(0.);
                (r * m, r * m.max(1.))
            }
        };
        if second < 0. || first < 0. {
            (first, second)
        } else {
            let keep = 1. - self.active_discount(&{ req.user });
            (first * keep, second * keep)
        }
    }

    pub fn spot_quote(&self, req: &Spot) -> Quote {
        let user = req.user;
        let state = if user == Address([255; 20]) || user == Address([254; 20]) {
            State::default()
        } else {
            lookup(&self.users, &{ user })
                .and_then(|row| row.state)
                .unwrap_or(State {
                    rates: self.rates,
                    ..State::default()
                })
        };
        let old = state.trial.map(|_| self.spot_legs(req, state.previous));
        let (first, second) = if req.settle {
            self.spot_legs(req, state.rates)
        } else {
            old.unwrap_or_else(|| self.spot_legs(req, state.rates))
        };
        let n = i64::try_from(req.notional).unwrap() as f64;
        let rate = second + first;
        let fee = truncate(rate * n);
        let mut debit = fee.max(0) as u64;
        let rebate = fee.min(0).unsigned_abs();
        let split = |amount: i64| {
            let share = if rate == 0. { 0. } else { first / rate };
            let left = truncate(amount as f64 * share);
            let right = amount.checked_sub(left).unwrap_or_else(|| {
                report_overflow(0);
                amount.saturating_sub(left)
            });
            [left, right]
        };
        if !req.settle {
            return Quote {
                referral: None,
                builder: None,
                debit,
                rebate,
                trial: 0,
                split: split(fee),
            };
        }
        let trial = old.map_or(0, |(x, y)| {
            truncate((y + x - rate).max(0.) * n).max(0) as u64
        });
        debit += trial;
        let mut builder = req.builder.map(|order| {
            let amount = truncate((order.amount as f64 / 100_000.) * n).max(0) as u64;
            debit = debit.checked_add(amount).unwrap_or_else(|| {
                report_overflow(0);
                debit.saturating_add(amount)
            });
            Builder {
                address: order.address,
                amount,
                shares: order.shares.clone(),
            }
        });
        let mut remaining = fee;
        let mut referral = None;
        if fee > 0 {
            let reward = builder
                .as_ref()
                .and_then(|b| self.incremental_discount(&{ b.address }, &{ req.user }, req.mode))
                .map_or(0, |r| truncate(r * fee as f64).max(0));
            if reward > 0 {
                if let Some(b) = &mut builder {
                    b.amount += reward as u64;
                }
                remaining -= reward;
            } else if let Some(recipient) = lookup(&self.users, &user).and_then(|row| row.referrer)
            {
                let fraction = self.referrer_fraction(&{ recipient }, &{ req.user }, req.mode);
                let amount = truncate(fraction * fee as f64).max(0);
                remaining -= amount;
                referral = Some(Credit {
                    amount: amount as u64,
                    recipient,
                });
            }
        }
        Quote {
            referral,
            builder,
            debit,
            rebate,
            trial,
            split: split(remaining),
        }
    }
}

#[cfg(test)]
mod checks;
