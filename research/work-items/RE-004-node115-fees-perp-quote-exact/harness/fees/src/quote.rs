// SPDX-License-Identifier: MIT
//! Node #115, 0x3c15ba0: fee quote of one perpetual fill.
use crate::types::*;
use base::{finite_clamp, report_overflow};
use std::panic::Location;

type Legs = (f64, f64);

pub(crate) fn truncate(x: f64) -> i64 {
    finite_clamp(x, i64::MIN as f64, i64::MAX as f64) as i64
}

fn signed(x: u64) -> i64 {
    i64::try_from(x).unwrap()
}

/// Who receives a part of a positive fee.
enum Paid {
    Builder(u64),
    Referrer(Credit),
}

impl Paid {
    fn amount(&self) -> u64 {
        match self {
            Paid::Builder(amount) => *amount,
            Paid::Referrer(credit) => credit.amount,
        }
    }
}

/// Takes the payment out of the fee and hands it to the builder or returns it as the referral.
#[inline(always)]
fn apply(paid: Option<Paid>, fee: i64, builder: &mut Option<Builder>) -> (i64, Option<Credit>) {
    match paid {
        None => (fee, None),
        Some(paid) => {
            let left = fee - signed(paid.amount());
            match paid {
                Paid::Builder(amount) => {
                    if let Some(b) = builder {
                        b.amount += amount;
                    }
                    (left, None)
                }
                Paid::Referrer(credit) => (left, Some(credit)),
            }
        }
    }
}

fn charge(address: Address, rate: u64, shares: &Vec<Share>, n: f64, debit: &mut u64) -> Builder {
    let amount = truncate((rate as f64 / 100_000.) * n).max(0) as u64;
    *debit = match debit.checked_add(amount) {
        Some(sum) => sum,
        None => {
            report_overflow(0, Location::caller());
            debit.saturating_add(amount)
        }
    };
    Builder {
        shares: shares.clone(),
        amount,
        address,
    }
}

impl Tracker {
    /// Active rates and, during a trial, the rates that apply without it.
    fn rates(&self, user: Address) -> (Rates, Option<Rates>) {
        if user == Address([255; 20]) || user == Address([254; 20]) {
            return (Rates::default(), None);
        }
        match self.users.get(&user) {
            Some(User { state: Some(s), .. }) => (
                Rates {
                    cross: s.rates.cross,
                    add: s.rates.add,
                    spot_cross: s.rates.spot_cross,
                    spot_add: s.rates.spot_add,
                },
                s.trial.map(|_| s.previous),
            ),
            _ => (
                Rates {
                    cross: self.rates.cross,
                    add: self.rates.add,
                    spot_cross: self.rates.spot_cross,
                    spot_add: self.rates.spot_add,
                },
                None,
            ),
        }
    }

    fn discounted(&self, user: Address, first: f64, second: f64) -> Legs {
        let keep = 1. - self.active_discount(&user);
        (first * keep, second * keep)
    }

    fn perp_legs(&self, req: &Request, rates: Rates) -> Legs {
        let rate = if req.cross { rates.cross } else { rates.add };
        let m = req.multiplier.unwrap_or(0.);
        let negative = rate < 0.;
        let reduced = req.reduced;
        let (x, y) = if negative {
            let p = (m / (m + 1.)).min(0.5);
            (p, 1. - p)
        } else {
            (m, m.max(1.))
        };
        let scale = if reduced { 0.1 } else { 1. };
        let b = y * rate;
        let a = x * rate * scale;
        let b = b * scale;
        if a < 0. || b < 0. {
            (a, b)
        } else {
            self.discounted(req.user, a, b)
        }
    }

    /// A builder with a positive reward comes first, then the user's referrer.
    #[inline]
    fn pay(&self, fee: i64, builder: Option<Address>, user: Address, mode: u8) -> Option<Paid> {
        if fee <= 0 {
            return None;
        }
        if let Some(b) = builder {
            if let Some(r) = self.incremental_discount(b, user, mode) {
                let reward = truncate(r * fee as f64);
                if reward > 0 {
                    return Some(Paid::Builder(reward as u64));
                }
            }
        }
        let Some(recipient) = self.users.get(&user).and_then(|row| row.referrer) else {
            return None;
        };
        let fraction = self.referrer_fraction(recipient, user, mode);
        Some(Paid::Referrer(Credit {
            amount: truncate(fraction * fee as f64).max(0) as u64,
            recipient,
        }))
    }

    #[inline(always)]
    fn quote(
        &self,
        user: Address,
        notional: u64,
        builder: Option<&Builder>,
        mode: u8,
        legs: impl Fn(Rates) -> Legs,
    ) -> Quote {
        let (active, previous) = self.rates(user);
        let old = previous.map(&legs);
        let (first, second) = legs(active);
        let n = signed(notional);
        let rate = second + first;
        let n = n as f64;
        let fee = truncate(rate * n);
        let mut debit = if fee <= 0 { 0 } else { fee as u64 };
        let rebate = if fee > 0 {
            0
        } else {
            fee.wrapping_neg() as u64
        };
        let split = |amount: i64| {
            let share = if rate == 0. { 0. } else { first / rate };
            let left = truncate(amount as f64 * share);
            let right = match amount.checked_sub(left) {
                Some(right) => right,
                None => {
                    report_overflow(0, Location::caller());
                    amount.saturating_sub(left)
                }
            };
            [left, right]
        };
        let trial = match old {
            Some((x, y)) => truncate((y + x - rate).max(0.) * n).max(0) as u64,
            None => 0,
        };
        debit += trial;
        let mut builder =
            builder.map(|order| charge(order.address, order.amount, &order.shares, n, &mut debit));
        let (remaining, referral) = apply(
            self.pay(fee, builder.as_ref().map(|b| b.address), user, mode),
            fee,
            &mut builder,
        );
        Quote {
            referral,
            builder,
            debit,
            rebate,
            trial,
            split: split(remaining),
        }
    }

    pub fn perp_quote(&self, req: &Request) -> Quote {
        self.quote(req.user, req.notional, req.builder, req.mode, |rates| {
            self.perp_legs(req, rates)
        })
    }
}
