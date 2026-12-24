// SPDX-License-Identifier: MIT
//! Node #115, 0x3c16680: fee quote of one spot fill.
use crate::types::*;
use base::{finite_clamp, report_overflow};
use std::panic::Location;

/// Second leg first, then the first leg.
type Legs = (f64, f64);

/// The four rates that apply to a user.
#[derive(Default, Copy, Clone)]
struct Applied {
    cross: f64,
    add: f64,
    spot_cross: f64,
    spot_add: f64,
}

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

fn done(
    referral: Option<Credit>,
    builder: Option<Builder>,
    debit: u64,
    rebate: u64,
    trial: u64,
    split: [i64; 2],
) -> Quote {
    Quote {
        referral,
        builder,
        debit,
        rebate,
        trial,
        split,
    }
}

impl Tracker {
    /// Active rates and, during a trial, the rates that apply without it.
    fn rates(&self, user: Address) -> (Applied, Option<Applied>) {
        if user == Address([255; 20]) || user == Address([254; 20]) {
            return (Applied::default(), None);
        }
        match self.users.get(&user) {
            Some(User { state: Some(s), .. }) => (
                Applied {
                    cross: s.rates.cross,
                    add: s.rates.add,
                    spot_cross: s.rates.spot_cross,
                    spot_add: s.rates.spot_add,
                },
                s.trial.map(|_| Applied {
                    cross: s.previous.cross,
                    add: s.previous.add,
                    spot_cross: s.previous.spot_cross,
                    spot_add: s.previous.spot_add,
                }),
            ),
            _ => (
                Applied {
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
        let first = first * keep;
        (second * keep, first)
    }

    fn spot_legs(&self, req: &Spot, rates: Applied) -> Legs {
        let pricing = req.pricing;
        let rate = if req.cross {
            rates.spot_cross
        } else {
            rates.spot_add
        };
        let (first, second) = match pricing {
            Pricing::Standard => (0., rate),
            Pricing::Fifth => (0., rate / 5.),
            Pricing::Scaled => {
                let r = rate.max(0.) * req.scale;
                let m = req.multiplier.unwrap_or(0.);
                (r * m, r * m.max(1.))
            }
        };
        if second < 0. || first < 0. {
            (second, first)
        } else {
            self.discounted(req.user, first, second)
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

    /// Without `settle` the rates before the trial win, and nobody is paid.
    #[inline(never)]
    fn spot_quote(&self, req: &Spot) -> Quote {
        let user = req.user;
        let legs = |rates: Applied| self.spot_legs(req, rates);
        let notional = req.notional;
        let builder = req.builder;
        let mode = req.mode;
        let settle = req.settle;

        let (active, previous) = self.rates(user);
        let old = previous.map(&legs);
        let (second, first) = if settle {
            legs(active)
        } else {
            old.unwrap_or_else(|| legs(active))
        };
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
        // Declared before the early return, so both exits end its scope.
        let mut paying: Option<Builder>;
        if !settle {
            return done(None, None, debit, rebate, 0, split(fee));
        }
        let trial = old.map_or(0, |(second, first)| {
            truncate((second + first - rate).max(0.) * n).max(0) as u64
        });
        debit += trial;
        paying =
            builder.map(|order| charge(order.address, order.amount, &order.shares, n, &mut debit));
        let (remaining, referral) = apply(
            self.pay(fee, paying.as_ref().map(|b| b.address), user, mode),
            fee,
            &mut paying,
        );
        done(referral, paying, debit, rebate, trial, split(remaining))
    }
}

/// Stand-ins for the two callers, 0x3c00900 and 0x3c11de0. The quote is private to their codegen unit.
impl Tracker {
    #[inline(never)]
    pub fn preview(
        &self,
        multiplier: Option<f64>,
        notional: u64,
        user: Address,
        mode: u8,
    ) -> Quote {
        self.spot_quote(&Spot {
            multiplier,
            scale: 1.,
            settle: false,
            pricing: Pricing::Scaled,
            notional,
            builder: None,
            user,
            cross: true,
            mode,
        })
    }

    #[inline(never)]
    pub fn settle(&self, req: Spot) -> Quote {
        self.spot_quote(&req)
    }
}
