// SPDX-License-Identifier: MIT
//! Spot orders of the borrow-lend backstop liquidator.
use crate::{qtys::scale_unsigned, route::*, spot_meta::SpotMeta};
use errm::{Error, S};
use num::unit;
use std::num::NonZeroU64;

/// Largest value of one order.
const MAX_VALUE: u64 = 50_000_000_000_000;

#[repr(C)]
pub struct Pace {
    pub time_constant_s: Option<f64>,
    pub interval_s: f64,
    pub user: User,
}

#[repr(C)]
pub struct Request<'a, const N: usize> {
    pub pair: u64,
    pub size: i64,
    pub px: NonZeroU64,
    pub ex: &'a mut Exchange<N>,
    pub sell: bool,
    pub reduce_only: bool,
}

/// 0x3d1a070 is matched elsewhere (RE-004-i3908-b11-spendable-freeze-and-collect). This stand-in returns the same two
/// values; the caller's code depends on that range.
#[inline(never)]
pub fn min_value(meta: &SpotMeta, pair: u64) -> u64 {
    let token = meta.0[pair as usize];
    if meta.0[4..].iter().any(|x| *x == token) {
        100_000_000
    } else {
        1_000_000_000
    }
}

/// About `1 - exp(-interval / constant)`, from three terms of the series; all of it without a constant.
pub fn part(constant: Option<f64>, interval: f64) -> f64 {
    match constant {
        None => 1.0,
        Some(c) => unit(if c >= interval {
            let x = -interval / c;
            1.0 - (1.0 + x + x * x / 2.0)
        } else {
            1.0
        }),
    }
}

/// Stands for a log line that is compiled out: the user is still read after the order.
#[inline(never)]
fn note(_user: User) {}

/// The body is a function of its own, because the user arrives by value and is copied once more for the call.
fn send<const N: usize>(pace: &Pace, user: User, r: Request<'_, N>) {
    let Request { size, px, ex, pair, sell, reduce_only } = r;
    let meta = &ex.spot_meta;
    let cap = MAX_VALUE / px;
    let size = scale_unsigned(size, part(pace.time_constant_s, pace.interval_s)).min(cap);
    let least = scale_unsigned(min_value(meta, pair) as i64, 1.2).div_ceil(px.get());
    let size = size.max(least);
    if size == 0 {
        return;
    }
    let result = route(
        Order { asset: pair, is_buy: sell, limit_px: px, sz: Some(size), reduce_only, kind: OrderType::Limit { tif: 1 }, cloid: None },
        user,
        Extra::Absent,
        ex,
    );
    match result {
        Ok(_receipt) => {
            base::is_debug();
        }
        Err(Error::E200(s)) => {
            if matches!(s, S::U8) {
                base::is_debug();
            }
        }
        Err(_e) => note(user),
    }
}

/// 0x276e8c0, 0x5939610, 0x5939bb0. Not public: the node calls the routing function directly, so neither is exported.
#[inline(never)]
fn place<const N: usize>(pace: &Pace, r: Request<'_, N>) {
    send(pace, pace.user, r)
}

/// Keeps the instances in this crate, as in the node.
#[inline(never)]
pub fn keep() -> Vec<*const ()> {
    vec![place::<100> as *const (), place::<200> as *const (), forget as fn(Option<Receipt>) -> bool as *const ()]
}
