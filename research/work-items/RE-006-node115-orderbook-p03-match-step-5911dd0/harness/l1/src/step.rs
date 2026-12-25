// SPDX-License-Identifier: MIT
//! Per-maker match step, one generic body for the two exchange layouts.
use crate::model::*;
use std::hint::black_box;
use std::sync::LazyLock;
/// Stand-in for the body of the fill builder (0x50bdcd0): enough code that it stays out of line, as in #115.
macro_rules! pad { ($($n:literal)*) => { $(black_box($n as u64);)* } }
static ARGS: LazyLock<String> = LazyLock::new(|| black_box(String::new()));
impl<const N: usize> Exch<N> {
    #[inline]
    fn dex(&self, asset: u64) -> &Dex { self.dexes.get((asset / 10_000) as usize).ok_or(L1Err::NoDex).unwrap() }
}
impl Rec {
    #[inline]
    fn new(fills: [Fill; 2], px: u64, asset: u64, sz: u64, clock: Clock, side: bool) -> Option<Rec> {
        let ntl = px.checked_mul(sz)?;
        if ntl > i64::MAX as u64 - 1 { return None; }
        Some(Rec { fills, px, asset, sz, ntl, w260: 0, clock, side })
    }
}
#[inline]
fn fills<const N: usize>(ex: &Exch<N>, asset: u64, sz: u64, resting: &Resting, taker: &Taker) -> [Fill; 2] {
    let dex = ex.dex(asset);
    let px = taker.px;
    let w58 = taker.w58;
    let w00 = taker.w00;
    let cloid = taker.cloid;
    let oid = taker.w48;
    let users = (taker.user, resting.user);
    let bs = if taker.side { (users.1, users.0) } else { users };
    let mk = |is_taker: bool| -> Fill {
        black_box((&bs, &*dex, &asset, &*resting, &oid, &px, &sz, &*ex, &w58, &w00, &cloid, taker.builder.as_ref(), is_taker));
        pad!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39);
        opaque()
    };
    [mk(false), mk(true)]
}
#[inline]
fn check(dex: &Dex, rec: Rec) -> Result<Rec, Checks> {
    let c = netting(dex, &rec);
    if c.0 && c.1 { Ok(rec) } else { Err(c) }
}
#[inline]
pub(crate) fn step<const N: usize>(asset: u64, resting: &Resting, ex: &Exch<N>, taker: &Taker, remaining: u64) -> Out {
    let dex = ex.dex(asset);
    let mut out = Out { fill: None, err: Ok(()), limit: remaining, cancel: None };
    run(&mut out, dex, asset, resting, ex, taker, remaining);
    out
}
#[inline]
fn run<const N: usize>(out: &mut Out, dex: &Dex, asset: u64, resting: &Resting, ex: &Exch<N>, taker: &Taker, remaining: u64) {
    if remaining == 0 { return; }
    if taker.user == resting.user {
        out.cancel = Some(Reason::SelfTrade);
        return;
    }
    let px = taker.px;
    let side = taker.side;
    if is_vault(&taker.user) && is_vault(&resting.user) {
        out.cancel = Some(Reason::SelfTrade);
        return;
    }
    let dex2 = ex.dex(asset);
    let avail = if resting.terms.reduce_only {
        let pos = position(dex2, resting.user, asset);
        if pos == 0 || ((pos <= 0) ^ side) {
            LazyLock::force(&ARGS);
            out.cancel = Some(Reason::ReduceOnly);
            return;
        }
        let abs = pos.unsigned_abs();
        let clamped = resting.sz.min(abs);
        if clamped < remaining && abs < resting.sz { out.cancel = Some(Reason::ReduceOnly); }
        clamped
    } else {
        resting.sz
    };
    if avail == 0 { return; }
    let mut sz = avail.min(remaining);
    let fee = fee_rate(dex, &FeeReq { builder: resting.terms.linked.as_ref().map(core::ptr::NonNull::from), asset, fees: &ex.fees, user: resting.user, mode: ex.flag, taker: false, side: !side });
    let (m, _) = max_sz(dex, asset, &resting.user, !side, px, cb, 0, fee);
    if m < sz {
        out.cancel = Some(Reason::Margin);
        sz = m;
        if sz == 0 { return; }
    }
    let dex3 = ex.dex(asset);
    let fee = fee_rate(dex3, &FeeReq { builder: taker.builder.as_ref().map(core::ptr::NonNull::from), asset, fees: &ex.fees, user: taker.user, mode: ex.flag, taker: true, side: side });
    let (t, t2) = max_sz(dex3, asset, &taker.user, side, px, cb, 0, fee);
    if t < sz {
        out.err = Err(if t2 < sz { Why::W3 } else { Why::W4 });
        out.limit = t;
        sz = t;
        if sz == 0 { return; }
    }
    let fills = fills(ex, asset, sz, resting, taker);
    let rec = Rec::new(fills, px, asset, sz, ex.clock, side).unwrap();
    match check(dex, rec) {
        Ok(rec) => out.fill = Some(rec),
        Err(c) => {
            let (maker_ok, taker_ok) = if side { (c.0, c.1) } else { (c.1, c.0) };
            if !maker_ok {
                out.cancel = Some(Reason::Margin);
            } else if !taker_ok {
                out.err = Err(Why::W3);
                out.limit = 0;
            }
        }
    }
}

#[inline(never)]
pub fn step_234(asset: u64, resting: &Resting, ex: &Exch<234>, taker: &Taker, remaining: u64) -> Out { step(asset, resting, ex, taker, remaining) }
#[inline(never)]
pub fn step_600(asset: u64, resting: &Resting, ex: &Exch<600>, taker: &Taker, remaining: u64) -> Out { step(asset, resting, ex, taker, remaining) }
