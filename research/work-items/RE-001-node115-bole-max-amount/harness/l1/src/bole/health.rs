//! Account summary (0x2bbc750, 0x2bbd0b0, 0x2bbbba0).
use super::reserve::*;
use super::user_state::{Position, UserBole};
use crate::meta::{wei_to_usd, Meta};
use crate::qtys::{mul_div, MathError, Usd, SCALE};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SideKind { Supply, Borrow }

#[repr(C)]
pub struct Summary { pub borrowed: Usd, pub supplied: Usd, pub a: Usd, pub b: Usd, pub c: Usd, pub plain: Usd }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level { Liquidatable, Relaxed, Margin, Healthy }

impl Summary {
    #[inline]
    pub fn level(&self) -> Level {
        if self.borrowed > self.c { Level::Liquidatable } else if self.borrowed > self.b { Level::Relaxed } else if self.borrowed > self.a { Level::Margin } else { Level::Healthy }
    }
}

#[inline]
fn fraction(a: u64, f: u64) -> Result<u64, MathError> { u64::try_from(a as u128 * f as u128 / SCALE as u128).map_err(|_| MathError::Overflow) }
#[inline]
fn a3(l: u64) -> u64 {
    if l >= SCALE / 2 { ((l as u128 + 2 * SCALE as u128) / 3) as u64 } else { (l as u128 * (3 * SCALE) as u128 / (SCALE + 2 * l) as u128) as u64 }
}
#[inline]
pub fn a2(l: u64) -> u64 {
    if l >= SCALE / 2 { ((l as u128 + SCALE as u128) / 2) as u64 } else { (l as u128 * (2 * SCALE) as u128 / (SCALE + l) as u128) as u64 }
}

pub fn summary<R: Reserves>(bole: &UserBole, pools: &R, meta: &Meta, skip: Option<u64>) -> Result<Summary, MathError> {
    let mut plain = Usd(0);
    let mut c = Usd(0);
    let mut b = Usd(0);
    let mut a = Usd(0);
    let mut borrowed = Usd(0);
    let mut supplied = Usd(0);
    for (&token, p) in bole.positions.iter() {
        let r = pools.get(token).ok_or(MathError::Missing)?;
        for i in 0..2usize {
            let k = [SideKind::Supply, SideKind::Borrow][i];
            let w = mul_div(of(p, k), side(r, k).index, SCALE, k == SideKind::Borrow)?;
            let v = value(r, w, token, matches!(k, SideKind::Borrow), meta)?;
            let slot = match k {
                SideKind::Supply => if r.ltv.is_some() { &mut supplied } else { plain += v; continue },
                SideKind::Borrow => &mut borrowed,
            };
            *slot += v;
        }
        let ltv = if Some(token) == skip { None } else { r.ltv };
        if let Some(ltv) = ltv {
            let hard = a3(ltv);
            let x = scaled(r, p, token, ltv, meta)?;
            let mid = a2(ltv);
            a += x;
            b += scaled(r, p, token, mid, meta)?;
            c += scaled(r, p, token, hard, meta)?;
        }
    }
    Ok(Summary { borrowed, supplied, a, b, c, plain })
}
#[inline]
fn of(p: &Position, k: SideKind) -> u64 { match k { SideKind::Borrow => p.legs[0].shares, SideKind::Supply => p.legs[1].shares } }
#[inline]
fn side(r: &Reserve, k: SideKind) -> &Side { match k { SideKind::Borrow => &r.sides[0], SideKind::Supply => &r.sides[1] } }
fn value(r: &Reserve, w: u64, token: u64, up: bool, meta: &Meta) -> Result<Usd, MathError> { wei_to_usd(w, token, r.price, up, meta).map(Usd).ok_or(MathError::Value) }
fn scaled(r: &Reserve, p: &Position, token: u64, f: u64, meta: &Meta) -> Result<Usd, MathError> {
    value(r, fraction(mul_div(p.legs[1].shares, r.sides[1].index, SCALE, false)?, f)?, token, false, meta)
}
