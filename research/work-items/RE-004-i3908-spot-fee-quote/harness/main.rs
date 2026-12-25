//! Rebuild of node #115 0x2bbfd50: a fee rate applied to a notional, in units of a given token. MIT.
#![allow(dead_code)]
use base::Meta2 as Meta;
use err::L1Err;
use std::hint::black_box;
mod err;
mod map;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: base::Jemalloc = base::Jemalloc;

#[repr(C)]
pub struct Ctx {
    pad: [u64; 16],
    token: Option<usize>,
    meta: Meta,
    pad2: [u64; 75],
    prices: map::Map<u64>,
}

impl Ctx {
    /// The stored price of a token, or the reference price from the metadata.
    #[inline]
    fn price(&self, token: usize) -> u64 {
        let meta = &self.meta;
        match self.prices.get(&token) {
            Some(p) => *p,
            None => base::reference(meta, token),
        }
    }
}

/// Boundary for 0x4217e60, which converts an amount to units of `token` at `price`.
#[inline(never)]
fn leg(amount: u64, token: usize, price: u64, up: bool, meta: &Meta) -> Option<u64> {
    black_box((token, price, up, meta));
    black_box(if price == 0 { None } else { Some(amount) })
}

#[inline(never)]
pub fn fee(rate: u32, pair: usize, sz: u64, px: u64, ctx: &Ctx) -> Result<u64, L1Err> {
    let token = ctx.token.ok_or(L1Err::E10a)?;
    let meta = &ctx.meta;
    let price = ctx.price(token);
    let ntl = notional(sz, px).ok_or(L1Err::E154)?;
    let ntl = i64::try_from(ntl).ok().ok_or(L1Err::E6d)?;
    let quote = spot_meta::spot(meta, pair).quote;
    let wei = base::wei(meta, quote, ntl as u64);
    match leg(wei, token, price, true, meta).and_then(|v| scaled(v, rate)) {
        Some(v) => Ok(v),
        None => Err(L1Err::Eb6),
    }
}

/// `sz * px`, below `i64::MAX`.
#[inline]
fn notional(sz: u64, px: u64) -> Option<u64> {
    let n = sz.checked_mul(px)?;
    if n < i64::MAX as u64 { Some(n) } else { None }
}

/// `v` times a rate in units of 1e-8, at most 1.01.
#[inline]
fn scaled(v: u64, rate: u32) -> Option<u64> {
    let k = rate as f64 / 1e8;
    if !(k <= 1.01) {
        return None;
    }
    Some(base::finite_clamp((k * v as f64).round(), 0.0, u64::MAX as f64) as u64)
}

fn main() {
    black_box(leg as fn(u64, usize, u64, bool, &Meta) -> Option<u64>);
    black_box(fee as fn(u32, usize, u64, u64, &Ctx) -> Result<u64, L1Err>);
    black_box(err::drop_err_aux as fn(L1Err));
    black_box(map::search::<u64> as fn(&std::collections::VecDeque<(usize, u64)>, &usize) -> Result<usize, usize>);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Token 7 is priced in the ring, 8 in the metadata; pair 0 has quote token 0.
    fn ctx(token: Option<usize>, prices: map::Map<u64>) -> Ctx {
        let spots = vec![base::Spot { base: 1, quote: 0, rest: [0; 2] }];
        Ctx { pad: [0; 16], token, meta: Meta { spots, tokens: Vec::new() }, pad2: [0; 75], prices }
    }
    fn ring(rows: &[(usize, u64)]) -> map::Map<u64> {
        map::Map::Small(rows.iter().copied().collect())
    }

    #[test]
    fn rate_is_in_units_of_1e_8_and_rounds_to_nearest() {
        let c = ctx(Some(7), ring(&[(3, 9), (7, 5)]));
        assert!(matches!(fee(100_000_000, 0, 10, 20, &c), Ok(200)));
        assert!(matches!(fee(1_000_000, 0, 10, 25, &c), Ok(3))); // 2.5 rounds away from zero
        assert!(matches!(fee(1_000_000, 0, 1, 249, &c), Ok(2)));
        assert!(matches!(fee(0, 0, 10, 20, &c), Ok(0)));
    }
    #[test]
    fn rate_above_1_01_is_refused() {
        let c = ctx(Some(7), ring(&[(7, 5)]));
        assert!(matches!(fee(101_000_000, 0, 10, 10, &c), Ok(101)));
        assert!(matches!(fee(101_000_001, 0, 10, 10, &c), Err(L1Err::Eb6)));
        assert!(matches!(fee(u32::MAX, 0, 10, 10, &c), Err(L1Err::Eb6)));
    }
    #[test]
    fn missing_token_is_an_error() {
        assert!(matches!(fee(1, 0, 1, 1, &ctx(None, ring(&[]))), Err(L1Err::E10a)));
    }
    #[test]
    fn notional_must_stay_below_i64_max() {
        let c = ctx(Some(7), ring(&[(7, 5)]));
        assert!(matches!(fee(0, 0, i64::MAX as u64 - 1, 1, &c), Ok(0)));
        assert!(matches!(fee(0, 0, i64::MAX as u64, 1, &c), Err(L1Err::E154)));
        assert!(matches!(fee(0, 0, u64::MAX, 2, &c), Err(L1Err::E154)));
    }
    #[test]
    fn price_comes_from_the_map_then_the_metadata() {
        let tree = |rows: &[(usize, u64)]| map::Map::Large(rows.iter().copied().collect());
        // The conversion stand-in fails for a zero price; the metadata stand-in returns the token.
        assert!(matches!(fee(100_000_000, 0, 1, 1, &ctx(Some(7), ring(&[(7, 0)]))), Err(L1Err::Eb6)));
        assert!(matches!(fee(100_000_000, 0, 1, 1, &ctx(Some(7), tree(&[(7, 0)]))), Err(L1Err::Eb6)));
        assert!(matches!(fee(100_000_000, 0, 1, 1, &ctx(Some(8), ring(&[(7, 0)]))), Ok(1)));
        assert!(matches!(fee(100_000_000, 0, 1, 1, &ctx(Some(0), tree(&[(7, 5)]))), Err(L1Err::Eb6)));
    }
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn unknown_pair_panics() {
        let _ = fee(1, 1, 1, 1, &ctx(Some(7), ring(&[(7, 5)])));
    }
}
