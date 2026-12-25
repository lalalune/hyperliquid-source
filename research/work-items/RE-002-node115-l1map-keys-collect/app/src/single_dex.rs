#![forbid(unsafe_code)]

use std::hint::black_box;
use ext::{DispatchError, L1Map, PerpDex, Unval};

pub struct Exchange;

#[inline(never)]
pub fn parse_dex_only<'a>(
    ex: &'a Exchange,
    coin: &'a Unval<String>,
) -> Result<&'a PerpDex, DispatchError> {
    if black_box(false) {
        panic!();
    }
    black_box((ex, coin));
    Err(DispatchError::TagF8)
}

#[inline(never)]
pub fn keep_drop_err1(e: DispatchError) {
    black_box(e);
}

#[inline(never)]
pub fn keep_drop_err2(e: DispatchError) {
    black_box(e);
}

#[inline(always)]
fn check_same_dex<'a>(
    ex: &'a Exchange,
    coins: &[&'a Unval<String>],
) -> Result<&'a PerpDex, DispatchError> {
    let mut dex: Option<&'a PerpDex> = None;
    for coin in coins {
        let d = parse_dex_only(ex, coin)?;
        let prev = *dex.get_or_insert(d);
        if d.token_50 != prev.token_50 {
            return Err(DispatchError::TagF8);
        }
    }
    dex.ok_or(DispatchError::TagF8)
}

#[inline(always)]
fn inner_collect_and_check<'a, V>(
    ex: &'a Exchange,
    map: &'a L1Map<Unval<String>, V>,
) -> Result<(Vec<&'a Unval<String>>, &'a PerpDex, bool), DispatchError> {
    let coins: Vec<&'a Unval<String>> = map.keys().collect();
    let dex = check_same_dex(ex, &coins)?;
    Ok((coins, dex, true))
}

#[inline(never)]
pub fn validate_map_single_dex<'a, V>(
    ex: &'a Exchange,
    map: &'a Unval<L1Map<Unval<String>, V>>,
) -> Result<(Vec<&'a Unval<String>>, &'a PerpDex, bool), DispatchError> {
    let map = map.validate_10000()?;
    inner_collect_and_check(ex, map)
}

#[inline(never)]
pub fn drv_stride32() -> for<'a> fn(
    &'a Exchange,
    &'a Unval<L1Map<Unval<String>, u64>>,
) -> Result<(Vec<&'a Unval<String>>, &'a PerpDex, bool), DispatchError> {
    validate_map_single_dex::<u64>
}

#[inline(never)]
pub fn drv_stride40() -> for<'a> fn(
    &'a Exchange,
    &'a Unval<L1Map<Unval<String>, [u64; 2]>>,
) -> Result<(Vec<&'a Unval<String>>, &'a PerpDex, bool), DispatchError> {
    validate_map_single_dex::<[u64; 2]>
}

#[inline(never)]
pub fn drv_stride48() -> for<'a> fn(
    &'a Exchange,
    &'a Unval<L1Map<Unval<String>, [u64; 3]>>,
) -> Result<(Vec<&'a Unval<String>>, &'a PerpDex, bool), DispatchError> {
    validate_map_single_dex::<[u64; 3]>
}

#[inline(never)]
pub fn drv_stride56() -> for<'a> fn(
    &'a Exchange,
    &'a Unval<L1Map<Unval<String>, [u64; 4]>>,
) -> Result<(Vec<&'a Unval<String>>, &'a PerpDex, bool), DispatchError> {
    validate_map_single_dex::<[u64; 4]>
}

#[inline(never)]
pub fn grow_other(n: usize) -> Vec<[u32; 3]> {
    let mut v: Vec<[u32; 3]> = Vec::new();
    v.reserve(n);
    v
}
