// SPDX-License-Identifier: MIT
//! Sales of a DEX's own account after a backstop liquidation.
use crate::{backstop::{part, Pace}, clearinghouses::Dex, perp::*, qtys::scale_unsigned, route::*};
use errm::{Error, S};
use std::{hint::black_box, num::NonZeroU64};

/// Least value of one order.
const MIN_VALUE: u64 = 12_000_000;

#[repr(C)]
pub struct Request<'a, const N: usize> {
    pub asset: u64,
    pub size: i64,
    pub px: NonZeroU64,
    pub ex: &'a mut State<N>,
    pub side: bool,
    pub reduce_only: bool,
}

impl Dex {
    /// 0x3d19870, matched elsewhere (RE-004-node115-perp-notional-cap); a stand-in body.
    #[inline(never)]
    pub fn notional_cap(&self, user: &Option<User>, asset: u64, n: u64) -> u64 {
        black_box((self, user));
        black_box(asset) * black_box(n)
    }
}

/// Stands for a log line that is compiled out: the user is still read after the order.
#[inline(never)]
fn note(_user: User) {}

/// The user is an optional argument, dropped before the order is built.
fn largest(dex: &Dex, user: Option<User>, asset: u64) -> u64 {
    dex.notional_cap(&user, asset, 1)
}

fn send<const N: usize>(pace: &Pace, user: User, r: Request<'_, N>) {
    let Request { asset, side, px, size, reduce_only, ex } = r;
    let dex = ex.dexs.get((asset / 10_000) as usize);
    let cap = largest(dex, None, asset) / px;
    let size = scale_unsigned(size, part(pace.time_constant_s, pace.interval_s)).min(cap);
    let size = size.max(MIN_VALUE.div_ceil(px.get()));
    if size == 0 {
        return;
    }
    let result = ex.place_perp(
        user,
        Order { asset, is_buy: side, limit_px: px, sz: Some(size), reduce_only, kind: OrderType::Limit { tif: 1 }, cloid: None },
        Extra::Absent,
    );
    match result {
        Ok(_placed) => {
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

/// 0x276e270 and 0x5938fc0 (list at +0x7c0), 0x593a150 (+0x1330).
#[inline(never)]
fn sell<const N: usize>(pace: &Pace, r: Request<'_, N>) {
    send(pace, pace.user, r)
}

#[inline(never)]
pub fn keep() -> Vec<*const ()> {
    vec![sell::<{ 0x7c0 / 8 }> as *const (), sell::<{ 0x1330 / 8 }> as *const (), crate::perp::forget as fn(Option<Placed>) -> bool as *const ()]
}
