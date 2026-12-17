#![forbid(unsafe_code)]

use std::hint::black_box;
use ext::{DispatchError, Perp, PerpDex, PerpDexs, Unval, parse_perp};

pub struct NoopAux;
#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);

#[repr(C)]
pub struct Exchange<A> {
    pub _pad0: [u8; 0x7c0],
    pub aux: A,
    pub perp_dexs: PerpDexs,
}

#[inline(never)]
pub fn parse_perp_coin<'a, A>(
    ex: &'a Exchange<A>,
    coin: &'a Unval<String>,
) -> Result<(&'a PerpDex, Perp), DispatchError> {
    let s = coin.validate()?;
    let dex = ex
        .perp_dexs
        .get_by_name(s.split_once(':').map_or("", |(d, _)| d))?;
    let perp = parse_perp(s, dex)?;
    Ok((dex, perp))
}

#[inline(always)]
fn parse_perp_coin_inline<'a, A>(
    ex: &'a Exchange<A>,
    coin: &'a Unval<String>,
) -> Result<(&'a PerpDex, Perp), DispatchError> {
    let s = coin.validate()?;
    let dex = ex
        .perp_dexs
        .get_by_name(s.split_once(':').map_or("", |(d, _)| d))?;
    let perp = parse_perp(s, dex)?;
    Ok((dex, perp))
}

#[inline(never)]
pub fn parse_perp_only<'a, A>(
    ex: &'a Exchange<A>,
    coin: &'a Unval<String>,
) -> Result<Perp, DispatchError> {
    let (_, perp) = parse_perp_coin_inline(ex, coin)?;
    Ok(perp)
}

#[inline(never)]
fn parse_dex_only<'a, A>(
    ex: &'a Exchange<A>,
    coin: &'a Unval<String>,
) -> Result<&'a PerpDex, DispatchError> {
    let (dex, _) = parse_perp_coin_inline(ex, coin)?;
    Ok(dex)
}

#[inline(never)]
pub fn drv_coin_noop() -> for<'a> fn(
    &'a Exchange<NoopAux>,
    &'a Unval<String>,
) -> Result<(&'a PerpDex, Perp), DispatchError> {
    parse_perp_coin::<NoopAux>
}

#[inline(never)]
pub fn drv_coin_live() -> for<'a> fn(
    &'a Exchange<LiveAux>,
    &'a Unval<String>,
) -> Result<(&'a PerpDex, Perp), DispatchError> {
    parse_perp_coin::<LiveAux>
}

#[inline(never)]
pub fn drv_perp_noop() -> fn(&Exchange<NoopAux>, &Unval<String>) -> Result<Perp, DispatchError> {
    parse_perp_only::<NoopAux>
}

#[inline(never)]
pub fn drv_perp_live() -> fn(&Exchange<LiveAux>, &Unval<String>) -> Result<Perp, DispatchError> {
    parse_perp_only::<LiveAux>
}

#[inline(never)]
pub fn drv_dex_noop(
    ex: &Exchange<NoopAux>,
    coin: &Unval<String>,
) -> Result<u64, DispatchError> {
    let dex = parse_dex_only(ex, coin)?;
    black_box(coin);
    Ok(dex.token_50)
}

#[inline(never)]
pub fn drv_dex_live(
    ex: &Exchange<LiveAux>,
    coin: &Unval<String>,
) -> Result<u64, DispatchError> {
    let dex = parse_dex_only(ex, coin)?;
    black_box(coin);
    Ok(dex.token_50)
}

#[inline(never)]
pub fn keep_find(s: &str) -> Option<usize> {
    s.find(':')
}

#[inline(never)]
pub fn keep_split(s: &str) -> Option<&str> {
    s.split(':').next()
}
