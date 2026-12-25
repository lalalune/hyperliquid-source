// SPDX-License-Identifier: MIT
//! Spot orders of the borrow-lend backstop liquidator.
use crate::{qtys::scale_unsigned, route::*, spot_meta::SpotMeta};
use errm::{Error, S};
use num::unit;
use std::num::NonZeroU64;

/// Largest value of one order.
const MAX_VALUE: u64 = 50_000_000_000_000;

/// Laid out by alignment: the constant at 0, the interval at 0x10 and the user at 0x18.
pub struct Pace {
    pub user: User,
    pub time_constant_s: Option<f64>,
    pub interval_s: f64,
}

/// Laid out by alignment and niche: pair, size, price, state, side, flag.
pub struct Request<'a, const N: usize> {
    pub pair: u64,
    pub sell: bool,
    pub px: NonZeroU64,
    pub size: i64,
    pub reduce_only: bool,
    pub ex: &'a mut Exchange<N>,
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
fn part(constant: Option<f64>, interval: f64) -> f64 {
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

/// Stand-ins for 0x3695f00, 0x3c11570 and 0x434f580 (their bodies are not modelled).
pub mod market {
    use crate::{route::Bounds, spot_meta::SpotMeta};
    use std::{hint::black_box, num::NonZeroU64};
    #[repr(C)]
    pub struct Quote {
        pub pair: u64,
        pub px: NonZeroU64,
        pub extra: u64,
    }
    #[inline(never)]
    pub fn quote(constant: &Option<f64>, token: u64, sell: bool, meta: &SpotMeta, slip: f64) -> Option<Quote> {
        black_box((constant, token, sell, meta, slip));
        black_box(Some(Quote { pair: 1, px: NonZeroU64::MIN, extra: 0 }))
    }
    #[inline(never)]
    pub fn mid(mids: &[u8; 0x10], pair: u64, books: &[u64; 4]) -> NonZeroU64 {
        black_box((mids, pair, books));
        black_box(NonZeroU64::MIN)
    }
    #[inline(never)]
    pub fn lots(amount: NonZeroU64, token: u64, meta: &SpotMeta) -> u64 {
        black_box((amount, token, meta));
        black_box(1)
    }
    /// Build device: other users of the map's hash and lookup, which the node calls out of line.
    #[inline(never)]
    pub fn keep_map(m: &mut indexmap::IndexMap<u64, Bounds>, k: u64, s: &std::hash::RandomState) -> u64 {
        use std::hash::BuildHasher;
        let a = black_box(m.swap_remove(&k)).is_some() as u64;
        let b = black_box(m.shift_remove(&black_box(k + 1))).is_some() as u64;
        let c = black_box(m.swap_remove_full(&black_box(k + 2))).is_some() as u64;
        let d = black_box(m.entry(black_box(k + 3))).index() as u64;
        let e = black_box(s.hash_one(k));
        let f = black_box(s.hash_one(black_box(k + 1)));
        let g = black_box(s.hash_one(black_box(k + 2)));
        a ^ b ^ c ^ d ^ e ^ f ^ g
    }
}

const SYSTEM_USER: User = [0xbb; 20];

/// Price and size of the order for one token. One function per state layout, so that each has a name of its own.
macro_rules! backstop_order {
    ($name:ident, $books:expr) => {
        #[inline(never)]
        fn $name(ex: &mut Exchange<{ $books - 0x6c8 }>, token: u64, sell: bool, amount: Option<NonZeroU64>, interval_s: f64) {
            let Some(amount) = amount else { return };
            let meta = &ex.spot_meta;
            let slip = if sell { 0.01 } else { 0.005 };
            let Some(market::Quote { pair, mut px, .. }) = market::quote(&ex.time_constant_s, token, sell, meta, slip) else { return };
            if let Some(b) = ex.bounds.get(&{ token }) {
                if let Some(bound) = if sell { b.min_px } else { b.max_px } {
                    // a sale is not placed below the lower bound, a purchase not at or above the upper one
                    let fine = if sell { px >= bound } else { px < bound };
                    if !fine {
                        px = bound;
                    }
                }
            }
            let cap = MAX_VALUE / market::mid(&ex.mids, pair, &ex.books);
            let size = cap.min(market::lots(amount, token, meta));
            if sell && size == 0 {
                return;
            }
            place(
                &Pace { user: SYSTEM_USER, time_constant_s: ex.time_constant_s, interval_s },
                Request { pair, sell, px, size: size as i64, reduce_only: false, ex },
            );
        }
    };
}
// 0x2c75420 and 0x560b5f0: the order books at 0x3ad8 of the state
backstop_order!(backstop_order_3ad8, 0x3ad8);
// 0x560b7f0: at 0x4648
backstop_order!(backstop_order_4648, 0x4648);

/// Keeps the instances in this crate, as in the node.
#[inline(never)]
pub fn keep() -> [*const (); 4] {
    [backstop_order_3ad8 as *const (), backstop_order_4648 as *const (), forget as fn(Option<Receipt>) -> bool as *const (), market::keep_map as *const ()]
}
