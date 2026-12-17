//! Ranking one position by leverage times profit.
use crate::account::{Account, Position};
use crate::meta::{Leverage, Meta, Oracle};
use risk::{event, summary, tiers, Kind, Summary};
use std::panic::Location;

pub type User = [u8; 20];

const FLOOR: f64 = 1e-8;

// One expansion gives both operations the same `Location`.
macro_rules! saturating {
    ($($name:ident $checked:ident $saturating:ident;)*) => {
        $(
            #[inline(always)]
            fn $name(a: i64, b: i64) -> i64 {
                match a.$checked(b) {
                    Some(value) => value,
                    None => {
                        event(0, Location::caller());
                        a.$saturating(b)
                    }
                }
            }
        )*
    };
}

saturating! {
    add checked_add saturating_add;
    sub checked_sub saturating_sub;
}

impl Position {
    #[inline(always)]
    fn notional(&self, mark: u64) -> i64 {
        i64::try_from(mark)
            .ok()
            .and_then(|mark| mark.checked_mul(self.size))
            .unwrap()
    }
}

#[inline(always)]
fn ratio(part: impl Fn() -> f64, whole: i64) -> f64 {
    if whole > 0 {
        (part() / whole as f64).max(FLOOR)
    } else {
        FLOOR
    }
}

#[inline(always)]
fn positive(value: i64) -> f64 {
    if value <= 0 {
        return 0.0;
    }
    value as f64
}

#[inline(always)]
fn score(
    account: &Account,
    asset: u64,
    mark: u64,
    side: bool,
    oracle: &Oracle,
    meta: &Meta,
) -> f64 {
    let Some(position) = account.position(asset).copied() else {
        return 0.0;
    };
    let notional = position.notional(mark);
    let size = notional.unsigned_abs();
    let meta = meta as *const Meta as usize;
    let margin = tiers(meta, position.table).maintenance(size);
    let summary = match position.leverage {
        Leverage::Isolated(_, balance) => Summary {
            value: add(notional, balance),
            notional: size,
            margin,
            word_18: add(notional, balance),
        },
        Leverage::Cross(_) => {
            let account = account as *const Account as usize;
            let oracle = oracle as *const Oracle as usize;
            // SAFETY: `meta` is the address of a `Meta`, which starts with a `u64`.
            unsafe { summary(account, false, Kind::Maintenance, oracle, meta) }
        }
    };
    let leverage = ratio(|| size as f64, summary.value);
    let entry = i64::try_from(position.entry).unwrap();
    let profit = sub(notional, if side { entry } else { -entry });
    leverage * ratio(|| positive(profit), entry)
}

/// `None` unless the user holds the asset on this side.
#[inline(never)]
pub fn rank(
    asset: u64,
    side: bool,
    oracle: &Oracle,
    meta: &Meta,
    user: &User,
    account: &Account,
) -> Option<(f64, User)> {
    let position = account.position(asset)?;
    if !((position.size != 0) & ((position.size > 0) == side)) {
        return None;
    }
    let mark = oracle.rows[(asset % 10_000) as usize].mark;
    Some((score(account, asset, mark, side, oracle, meta), *user))
}
