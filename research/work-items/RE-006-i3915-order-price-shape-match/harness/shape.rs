// SPDX-License-Identifier: MIT
// Clean-room reconstruction of the node #115 orderbook OrderPriceShape
// twins (`0x5a21510`, `0x5a21ed0`).
#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::hint::black_box;
use core::num::NonZeroU64;
use stubs::*;

mod sys_mod {
    use super::User;
    pub static SYS_FF: User = [0xff; 20];
    pub static SYS_EE: User = [0xee; 20];
}
use sys_mod::{SYS_EE, SYS_FF};

#[repr(C)]
pub struct Linked {
    pub legs: Vec<[u64; 4]>,
    pub w18: u64,
    pub user: User,
}

pub enum Group {
    None,
    Peer(u64),
    Other(u64),
}

#[repr(u64)]
pub enum OrderDesc {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
    F = 5,
    G = 6,
    H = 7,
    I = 8,
    Twap(u64) = 9,
    TrailingStopMarket = 10,
}

#[repr(C)]
pub struct Terms {
    pub lots: Option<u64>,
    pub parent: Option<u64>,
    pub group: Group,
    pub children: Vec<u64>,
    pub kind: OrderDesc,
    pub linked: Option<Linked>,
    pub limit: u64,
    pub time: u64,
    pub reduce: bool,
    pub cloid: Option<[u8; 16]>,
    pub side: Side,
}

#[derive(Copy, Clone)]
pub enum PriceMove {
    Bps(u64),
    Amount(u64),
}

#[repr(C)]
pub struct Trailing {
    pub t: Terms,
    pub price_move: PriceMove,
    pub opt_ref: Option<NonZeroU64>,
    pub stop_px: Option<NonZeroU64>,
}

#[repr(C)]
pub struct PriceReq {
    pub price_move: PriceMove,
    pub asset: usize,
    pub sz: u64,
    pub opt_ref: Option<NonZeroU64>,
    pub side: Side,
    pub reduce_only: bool,
}

#[repr(C)]
pub struct Exchange<const P: usize> {
    pub pad0: [u8; 0x10],
    pub last_alert: u64,
    pub pad1: [u8; 0x10],
    pub now: u64,
    pub pad2: [u8; 0x30],
    pub date: DateTriple,
    pub pad3: [u8; 0x7c0 - 0x6c],
    pub extra: [u8; P],
    pub clearinghouses: Vec<Clearinghouse>,
    pub pad4: [u8; 0x3ac0 - 0x7d8],
    pub perp_dexs: Vec<PerpDex>,
    pub pad5: [u8; 0x4220 - 0x3ad8],
    pub band_p: f64,
    pub limit_time: u64,
    pub pad6: [u8; 0x4294 - 0x4230],
    pub min_date: DateTriple,
}

#[repr(C)]
pub struct BookTop {
    pub q0: Option<NonZeroU64>,
    pub q1: Option<NonZeroU64>,
    pub pad0: u64,
    pub pad1: u64,
}

#[inline(never)]
fn ref_lookup<const P: usize>(
    ch: &Clearinghouse,
    mut u: User,
    asset: usize,
    sz: u64,
    reduce: bool,
    state: &Exchange<P>,
) -> Result<(), L1Err> {
    u[0] ^= 1;
    black_box((ch, &mut u, asset, sz, reduce, state));
    black_box(Ok(()))
}

#[inline(never)]
fn tick_step(ch: &Clearinghouse, asset: usize, pre_grid: NonZeroU64) -> NonZeroU64 {
    black_box((ch, asset, pre_grid));
    black_box(NonZeroU64::MIN)
}

#[inline(never)]
fn second_lookup<const P: usize>(ch: &Clearinghouse, asset: usize, state: &Exchange<P>) -> BookTop {
    black_box((ch, asset, state));
    black_box(BookTop {
        q0: None,
        q1: None,
        pad0: 0,
        pad1: 0,
    })
}

#[inline(always)]
fn float_to_u64_min1(v: f64) -> u64 {
    let x = v.max(0.0);
    let cap = f64::from_bits(0x43f0_0000_0000_0000);
    let y = if x.is_finite() {
        if x > cap {
            cap
        } else {
            x
        }
    } else {
        0.0
    };
    (y as u64).max(1)
}

#[inline]
fn before_activation(counter: u64, base: u64) -> bool {
    let (sum, carry) = base.overflowing_add(5_000);
    let threshold = if carry {
        base.saturating_add(5_000)
    } else {
        sum
    };
    counter >= threshold
}

#[inline]
fn check_notional(
    ch: &Clearinghouse,
    user: User,
    asset: usize,
    sz: u64,
    mark: u64,
    price: u64,
    moved_ref: u64,
) -> Result<(), L1Err> {
    let top = mark.max(price);
    let top = if top <= moved_ref { moved_ref } else { top };
    let (worst, ov) = top.overflowing_mul(sz);
    if ov | (worst > u64::MAX / 10) {
        return Err(L1Err::MaxNotional);
    }
    let avail = available_notional(ch, Some(user), asset, 10);
    let ok = match price.checked_mul(sz) {
        Some(v) if v <= 0x7fff_ffff_ffff_fffe => v <= avail,
        _ => false,
    };
    if !ok {
        return Err(L1Err::InsufficientAvail((avail as f64) / 1_000_000.0));
    }
    Ok(())
}

#[inline(always)]
fn shape_impl<const P: usize>(
    req: PriceReq,
    user: User,
    state: &Exchange<P>,
) -> Result<Trailing, L1Err> {
    let asset = req.asset;
    let side = req.side;
    let sz = req.sz;
    let reduce = req.reduce_only;
    let price_move = req.price_move;
    let opt_ref = req.opt_ref;

    if user_blocked(&user) {
        return Err(L1Err::UserBlocked);
    }
    let pdi = asset / 10_000;
    let ch = state
        .clearinghouses
        .get(pdi)
        .ok_or(L1Err::UnknownPdi)
        .unwrap();
    ref_lookup(ch, user, asset, sz, reduce, state)?;
    let _dex = state.perp_dexs.get(pdi).ok_or(L1Err::UnknownPdi).unwrap();
    let mark = ch.oracle_pxs[asset % 10_000].mark_px;

    let raw_ref = opt_ref.unwrap_or(mark);
    let take_mark = mark == raw_ref || ((mark < raw_ref) ^ (side == Side::Ask));
    let (chosen_ref, stop_px) = if take_mark {
        (mark, Some(mark))
    } else {
        (raw_ref, None)
    };

    let moved_ref = match (side, price_move) {
        (Side::Ask, PriceMove::Amount(d)) => chosen_ref.get().saturating_sub(d),
        (Side::Bid, PriceMove::Amount(d)) => chosen_ref.get().checked_add(d).unwrap_or(0),
        (s, PriceMove::Bps(bps)) => {
            let div = match s {
                Side::Ask => -100_000.0,
                Side::Bid => 100_000.0,
            };
            let delta = (bps as f64) / div;
            let base = chosen_ref.get() as f64;
            let v = (delta + 1.0) * base;
            float_to_u64_min1(v.round())
        }
    };
    let moved_ref = NonZeroU64::new(moved_ref)
        .ok_or(L1Err::InvalidMovedRef)?
        .get();

    let moved_f = moved_ref as f64;
    let slip = match side {
        Side::Bid => 1.1,
        Side::Ask => 0.9,
    };
    let pre_grid = NonZeroU64::new(float_to_u64_min1((slip * moved_f).round())).unwrap();
    let tick = tick_step(ch, asset, pre_grid).get();
    let mut q = pre_grid.get() / tick;
    if matches!(side, Side::Ask) {
        q = q.saturating_add(1);
    }
    let price = q.saturating_mul(tick).max(1);

    check_notional(ch, user, asset, sz, mark.get(), price, moved_ref)?;

    let (q0, q1, skip) = {
        let bbo = second_lookup(ch, asset, state);
        let (q0, q1) = (bbo.q0, bbo.q1);
        let skip = skip_min_notional(ch, user, asset, sz, side);
        (q0, q1, skip)
    };
    if !skip {
        let q = match side {
            Side::Ask => q0,
            Side::Bid => q1,
        };
        let chosen = q.map_or(price, |q| {
            let q = q.get();
            match side {
                Side::Ask if price <= q => Some(q),
                Side::Bid if price >= q => Some(q),
                _ => None,
            }
            .unwrap_or(price)
        });
        let bad = match chosen.checked_mul(sz) {
            Some(prod) if prod <= 0x7fff_ffff_ffff_fffe => {
                prod <= 9_999_999 && user != SYS_FF && user != SYS_EE
            }
            _ => true,
        };
        if bad {
            return Err(BookErr::MinTradeNtl(10.0).into_l1_err(asset));
        }
    }

    let cur_date = state.date;
    let cur_now = state.now;
    if cur_date < state.min_date {
        return Err(L1Err::RateLimited(before_activation(
            cur_now,
            state.last_alert,
        )));
    }
    if cur_now < state.limit_time {
        return Err(L1Err::RateLimited(before_activation(
            cur_now,
            state.last_alert,
        )));
    }

    let p = state.band_p;
    if !band_exempt(&user) {
        let r = (price as f64) / moved_f - 1.0;
        let ok = p > r.abs() || (r > 0.0 && 1.0 > p && (1.0 / (1.0 - p) - 1.0) >= r);
        if !ok {
            return Err(L1Err::PriceBand(p * 100.0));
        }
    }

    let stamp = make_stamp(state.date);
    Ok(Trailing {
        t: Terms {
            lots: Some(sz),
            parent: None,
            group: Group::None,
            children: Vec::new(),
            kind: OrderDesc::TrailingStopMarket,
            linked: None,
            limit: price,
            time: stamp,
            reduce,
            cloid: None,
            side,
        },
        price_move,
        opt_ref,
        stop_px,
    })
}

#[inline(never)]
pub fn shape_low(req: PriceReq, user: User, state: &Exchange<0>) -> Result<Trailing, L1Err> {
    shape_impl(req, user, state)
}

#[inline(never)]
pub fn shape_high(req: PriceReq, user: User, state: &Exchange<0xb70>) -> Result<Trailing, L1Err> {
    shape_impl(req, user, state)
}

pub fn anchor_keep() {
    black_box(shape_low as fn(PriceReq, User, &Exchange<0>) -> Result<Trailing, L1Err>);
    black_box(shape_high as fn(PriceReq, User, &Exchange<0xb70>) -> Result<Trailing, L1Err>);
}
