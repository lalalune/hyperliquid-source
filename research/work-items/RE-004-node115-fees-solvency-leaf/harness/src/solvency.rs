//! Second pass of the fee solvency check: every scale and every notional from 1 to 10,000,000 in parallel.
use qtys::{finite_clamp, overflow_event, LimitedDisplay};
use rayon::prelude::*;
use std::panic::Location;

#[track_caller]
#[inline]
fn sub_ntli(a: i64, b: i64) -> i64 {
    a.checked_sub(b).unwrap_or_else(|| {
        overflow_event(0, Location::caller());
        a.saturating_sub(b)
    })
}

#[track_caller]
#[inline]
fn add_ntli(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            overflow_event(0, Location::caller());
            (a as i128 + b as i128).clamp(i64::MIN as i128, i64::MAX as i128) as i64
        }
    }
}

#[track_caller]
#[inline]
fn add_ntl(a: u64, b: u64) -> u64 {
    a.checked_add(b).unwrap_or_else(|| {
        overflow_event(0, Location::caller());
        a.saturating_add(b)
    })
}

#[inline]
fn to_ntli(x: f64) -> i64 {
    finite_clamp(x, i64::MIN as f64, i64::MAX as f64) as i64
}

#[derive(Debug)]
pub struct Inputs {
    pub base: f64,
}

pub enum Failure {
    Fee(String),
    Net(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ntli(i64);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ntl(u64);
impl Ntli {
    #[inline]
    fn scale(self, by: f64) -> Self {
        Self(to_ntli(by * self.0 as f64))
    }
    #[inline]
    fn of(n: Ntl) -> Self {
        Self(n.0.try_into().unwrap())
    }
    #[inline]
    fn plus(self, o: Self) -> Self {
        Self(add_ntli(self.0, o.0))
    }
    #[inline]
    fn minus(self, o: Self) -> Self {
        Self(sub_ntli(self.0, o.0))
    }
    #[inline]
    fn neg(self) -> bool {
        self.0 < 0
    }
    #[inline]
    fn abs(self) -> Ntl {
        Ntl(self.0.unsigned_abs())
    }
    #[inline]
    fn pos(self) -> Ntl {
        Ntl(self.0.max(0) as u64)
    }
}

/// The part of a fee that the referrer keeps; a negative part ends the check with a text that names the fee.
macro_rules! keep {
    ($fee:ident, $rate:ident, $inputs:ident) => {{
        let kept = $fee.scale(*$rate);
        if kept.neg() {
            return Some(Failure::Fee(format!(
                concat!("{} @@ [args: {:?}] @ [max_keep: {:?}] @ [", stringify!($fee), ": {:?}]"),
                LimitedDisplay(format_args!("invalid fees")),
                LimitedDisplay($inputs),
                LimitedDisplay($rate),
                LimitedDisplay(&$fee),
            )));
        }
        kept
    }};
}

#[inline(never)]
pub fn check(
    scales: [f64; 6],
    min_cross: &f64,
    max_staking_discount: &f64,
    max_keep: &f64,
    inputs: &Inputs,
    min_add: &f64,
    max_cross: &f64,
) -> Option<Failure> {
    scales
        .into_par_iter()
        .flat_map(|scale| (1..=10_000_000u64).into_par_iter().map(move |n| (scale, n)))
        .filter_map(move |(scale, n)| {
            let ntli = Ntli::of(Ntl(n));
            let discounted_fee = ntli.scale(*min_cross * (1.0 - *max_staking_discount) * scale);
            let kept = keep!(discounted_fee, max_keep, inputs);
            let add = ntli.scale(*min_add * scale);
            let net = discounted_fee.minus(kept).plus(add);
            if net.neg() {
                return Some(Failure::Net(format!(
                    "{} @@ [args: {:?}] @ [ntli: {:?}] @ [scale: {:?}]",
                    LimitedDisplay(format_args!("invalid fees")),
                    LimitedDisplay(inputs),
                    LimitedDisplay(&ntli),
                    LimitedDisplay(&scale),
                )));
            }
            let max_fee = ntli.scale(scale * *max_cross);
            let kept = keep!(max_fee, max_keep, inputs);
            if add_ntl(kept.pos().0 + max_fee.pos().0, add.abs().0) >= n {
                return Some(Failure::Net(format!(
                    "{} @@ [args: {:?}] @ [ntli: {:?}] @ [scale: {:?}]",
                    LimitedDisplay(format_args!("invalid fee rounding")),
                    LimitedDisplay(inputs),
                    LimitedDisplay(&ntli),
                    LimitedDisplay(&scale),
                )));
            }
            None
        })
        .find_first(|_| true)
}
