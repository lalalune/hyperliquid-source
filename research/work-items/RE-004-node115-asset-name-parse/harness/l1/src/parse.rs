//! Asset name parsing.

use std::hint::black_box;

use crate::err::L1Err;
use crate::names::{Asset, Dexes, Spot, StateA, StateB};

/// Boundary for `0x46aa760` (body not modelled).
#[inline(never)]
pub(crate) fn spot_index_46aa760(name: &str) -> Result<u64, L1Err> {
    // node 115 lists this call in its LSDA (it may unwind): keep it from being inferred nounwind.
    if black_box(false) {
        panic!()
    }
    black_box(name);
    black_box(Ok(0))
}

/// Boundary for `0x46aa570` (body not modelled).
#[inline(never)]
pub(crate) fn spot_lookup_46aa570(index: u64, infos: &Vec<[usize; 4]>) -> (bool, usize) {
    let index = index as usize;
    // node 115 lists this call in its LSDA (it may unwind): keep it from being inferred nounwind.
    if black_box(false) {
        panic!()
    }
    (black_box(index) < black_box(infos).len(), index)
}

/// Boundary for the GOT slot `0x64e6a68` (`0x446af70`, body not modelled).
#[inline(never)]
pub fn dex_by_name_446af70(dexes: &Dexes, name: &str) -> Result<usize, L1Err> {
    black_box((dexes, name));
    // node 115 lists this call in its LSDA (it may unwind): keep it from being inferred nounwind.
    if black_box(false) {
        panic!()
    }
    black_box(Ok(0))
}

/// Boundary for the GOT slot `0x64e69b8` (`0x421a8b0`, body not modelled).
#[inline(never)]
pub fn perp_asset_421a8b0(name: &str, dex: usize) -> Result<usize, L1Err> {
    black_box((name, dex));
    // node 115 lists this call in its LSDA (it may unwind): keep it from being inferred nounwind.
    if black_box(false) {
        panic!()
    }
    black_box(Ok(0))
}

#[inline(always)]
fn parse(spot: &Spot, dexes: &Dexes, name: &String) -> Result<Asset, L1Err> {
    let infos = &spot.infos;
    let _spot_err = match spot_index_46aa760(name)
        .and_then(|index| {
            let (found, spot) = spot_lookup_46aa570(index, infos);
            if found { Ok(spot) } else { Err(L1Err::UnknownAssetName(name.to_string())) }
        })
    {
        Ok(spot) => return Ok(Asset::Spot(spot)),
        Err(e) => e,
    };
    perp_index(dexes, name).map(Asset::Perp)
}

#[inline]
fn perp_index(dexes: &Dexes, name: &str) -> Result<usize, L1Err> {
    let dex = dex_by_name_446af70(dexes, name.split_once(':').map_or("", |(dex, _)| dex))?;
    perp_asset_421a8b0(name, dex)
}

/// Target `0x2c6fa00` (940 B).
#[inline(never)]
pub fn parse_2c6fa00(state: &StateB, name: &String) -> Result<Asset, L1Err> {
    parse(&state.spot, &state.dexes, name)
}

/// Target `0x2c6fdb0` (940 B).
#[inline(never)]
pub fn parse_2c6fdb0(state: &StateA, name: &String) -> Result<Asset, L1Err> {
    parse(&state.spot, &state.dexes, name)
}

/// Build device: other users of the char searcher in this module.
#[inline(never)]
pub fn company_a(s: &str) -> Option<usize> { s.find(':') }

#[inline(never)]
pub fn company_b(s: &str) -> Option<&str> { s.split_once(':').map(|(_, b)| b) }

#[inline(never)]
pub fn company_c(s: &str) -> Option<usize> { s.rfind(':').or(s.find('@')) }

#[inline(never)]
pub fn anchor() {
    black_box(company_a as fn(&str) -> Option<usize>);
    black_box(company_b as fn(&str) -> Option<&str>);
    black_box(company_c as fn(&str) -> Option<usize>);
    black_box(dex_by_name_446af70 as fn(&Dexes, &str) -> Result<usize, L1Err>);
    black_box(perp_asset_421a8b0 as fn(&str, usize) -> Result<usize, L1Err>);
    black_box(parse_2c6fa00 as fn(&StateB, &String) -> Result<Asset, L1Err>);
    black_box(parse_2c6fdb0 as fn(&StateA, &String) -> Result<Asset, L1Err>);
}
