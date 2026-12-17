// SPDX-License-Identifier: MIT
//! Node #115, 0x3c15ba0. Layout projection shared by the three discount methods.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::num::NonZeroU32;
pub mod referral_volume;
pub mod volume_fold;
use referral_volume::{Rows, TokenVolumes};
use volume_fold::report_overflow;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Address(pub [u8; 20]);
impl Hash for Address {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
pub struct State {
    pub rates: [f64; 4],
    pub staked: f64,
    unused: [u64; 4],
    pub previous: [f64; 4],
    pub trial: Option<NonZeroU32>,
    pub scale: f64,
}

#[repr(C)]
pub struct StakeUser {
    pub state: Option<State>,
    unused: [u64; 4],
    pub volumes: TokenVolumes,
    pad: u32,
    pub referrer: Option<Address>,
}

#[repr(C)]
#[derive(Default)]
pub struct StakeTracker {
    prefix: [u64; 6],
    pub tiers: Vec<(f64, f64)>,
    unused: [u64; 4],
    pub rates: [f64; 4],
    pub rate: f64,
    pub spot_fraction: f64,
    pad: [u64; 3],
    pub users: IndexMap<Address, StakeUser>,
}

#[inline(never)]
fn lookup<'a>(users: &'a IndexMap<Address, StakeUser>, address: &Address) -> Option<&'a StakeUser> {
    users.get(address)
}

include!("discounts.rs");

#[repr(C)]
#[derive(Clone, Debug, PartialEq)]
pub struct Builder {
    pub shares: Vec<[u64; 4]>,
    pub amount: u64,
    pub address: Address,
}

#[repr(C)]
pub struct Request<'a> {
    pub multiplier: Option<f64>,
    pub reduced: bool,
    pub notional: u64,
    pub builder: Option<&'a Builder>,
    pub user: Address,
    pub cross: bool,
    pub mode: u8,
}

#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Credit {
    pub amount: u64,
    pub recipient: Address,
}

#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Quote {
    pub referral: Option<Credit>,
    pub builder: Option<Builder>,
    pub debit: u64,
    pub rebate: u64,
    pub trial: u64,
    pub split: [i64; 2],
}

fn truncate(x: f64) -> i64 {
    let low = i64::MIN as f64;
    let high = i64::MAX as f64;
    if !x.is_finite() {
        0
    } else if x < low || x > high {
        x.clamp(low, high) as i64
    } else {
        x as i64
    }
}

impl StakeTracker {
    #[inline(always)]
    fn legs(&self, req: &Request, rates: [f64; 4]) -> (f64, f64) {
        let rate = if req.cross { rates[0] } else { rates[1] };
        let m = req.multiplier.unwrap_or(0.);
        let (x, y) = if rate < 0. {
            let p = (m / (m + 1.)).min(0.5);
            (p, 1. - p)
        } else {
            (m, m.max(1.))
        };
        let scale = if req.reduced { 0.1 } else { 1. };
        let a = x * rate * scale;
        let b = y * rate * scale;
        if a < 0. || b < 0. {
            (a, b)
        } else {
            let keep = 1. - self.active_discount(&{ req.user });
            (a * keep, b * keep)
        }
    }

    pub fn perp_quote(&self, req: &Request) -> Quote {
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
        let old = state.trial.map(|_| {
            let (a, b) = self.legs(req, state.previous);
            a + b
        });
        let (first, second) = self.legs(req, state.rates);
        let n = i64::try_from(req.notional).unwrap() as f64;
        let rate = second + first;
        let fee = truncate(rate * n);
        let trial = old.map_or(0, |r| truncate((r - rate).max(0.) * n).max(0) as u64);
        let mut debit = fee.max(0) as u64 + trial;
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
        let share = if rate == 0. { 0. } else { first / rate };
        let left = truncate(remaining as f64 * share);
        let right = remaining.checked_sub(left).unwrap_or_else(|| {
            report_overflow(0);
            remaining.saturating_sub(left)
        });
        Quote {
            referral,
            builder,
            debit,
            rebate: fee.min(0).unsigned_abs(),
            trial,
            split: [left, right],
        }
    }
}

#[cfg(test)]
mod checks;
