//! RE-010, #115. Compare only the complete direct and timed handlers.
#![forbid(unsafe_code)]
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);

#[repr(C)]
pub struct Exchange {
    opaque: [u8; 0x90],
    spot: [u8; 16],
    more: [u8; 0x7c0 - 0xa0],
    dexes: [u8; 16],
}

use resolver::{market, ActionError, Market};
// Retain the 15 success tags and 16-byte alignment for the Result niche.
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    Cancel(Result<(), ActionError>) = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;

#[repr(C)]
pub struct Margin {
    amount: i64,
    asset: u32,
    is_buy: bool,
}
#[repr(C)]
pub struct TopUp {
    leverage: String,
    asset: u32,
}
#[repr(C)]
pub struct Leverage {
    leverage: u32,
    asset: u32,
    cross: bool,
}
#[inline(never)]
fn margin(ex: &mut Exchange, mut user: User, id: usize, amount: i64) -> Result<(), ActionError> {
    black_box((ex, &mut user, id, amount));
    black_box(Ok(()))
}
#[inline(never)]
fn top_up(ex: &mut Exchange, mut user: User, id: usize, leverage: f64) -> Result<(), ActionError> {
    black_box((ex, &mut user, id, leverage));
    black_box(Ok(()))
}
#[inline(never)]
fn leverage(
    ex: &mut Exchange,
    mut user: User,
    id: usize,
    cross: bool,
    value: u32,
) -> Result<(), ActionError> {
    black_box((ex, &mut user, id, cross, value));
    black_box(Ok(()))
}
#[inline(never)]
pub fn inner_37(a: &Margin, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let asset = a.asset;
    let amount = a.amount;
    let id = match market(asset, &ex.dexes, &ex.spot)? {
        Market::Perp(id) => id,
        Market::Spot(id) => return Err(ActionError::SpotNotSupported(id)),
    };
    let magnitude = amount.unsigned_abs();
    if magnitude < 0x0ccc_cccc_cccc_cccc {
        margin(ex, *user, id, amount)
    } else {
        return Err(ActionError::Overflow(magnitude));
    }?;
    Ok(Success::Unit)
}
#[inline(never)]
pub fn inner_38(a: &TopUp, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let id = match market(a.asset, &ex.dexes, &ex.spot)? {
        Market::Perp(id) => id,
        Market::Spot(id) => return Err(ActionError::SpotNotSupported(id)),
    };
    if a.leverage.len() <= 100 {
        let value = parse_value(&a.leverage)?;
        top_up(ex, *user, id, value)?;
        Ok(Success::Unit)
    } else {
        Err(ActionError::TooLong(&a.leverage))
    }
}
#[inline(never)]
pub fn inner_39(a: &Leverage, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    let Leverage {
        asset,
        cross,
        leverage: value,
    } = *a;
    let id = match market(asset, &ex.dexes, &ex.spot)? {
        Market::Perp(id) => id,
        Market::Spot(id) => return Err(ActionError::SpotNotSupported(id)),
    };
    leverage(ex, *user, id, cross, value)?;
    Ok(Success::Unit)
}

#[inline(always)]
fn parse_value(t: &str) -> Result<f64, ActionError> {
    let d = resolver::parse(t)?;
    resolver::convert(&d).ok_or(ActionError::NotRepresentable)
}

fn main() {
    black_box(std::mem::drop::<ActionError> as *const ());
    black_box(inner_37 as *const ());
    black_box(inner_38 as *const ());
    black_box(inner_39 as *const ());
    black_box(margin as *const ());
    black_box(top_up as *const ());
    black_box(leverage as *const ());
}
