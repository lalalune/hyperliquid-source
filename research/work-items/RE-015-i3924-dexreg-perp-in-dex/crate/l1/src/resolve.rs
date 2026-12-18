//! Wire asset number to a perp asset or a spot pair.

use std::hint::black_box;

use crate::dexes::Dexes;
use crate::err::L1Err;
use crate::meta::SpotMeta;

const OUTCOME_BASE: u64 = 100_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Asset {
    Perp(u64),
    Spot(u64),
}

/// Boundary for `0x46aa570` (body not modelled).
#[inline(never)]
fn spot_of(id: u64, meta: &SpotMeta) -> Option<usize> {
    black_box((id, meta.spot_infos.len()));
    black_box(None)
}

fn add_clamped(a: u64, b: u64) -> u64 {
    let (sum, overflowed) = a.overflowing_add(b);
    if overflowed { a.saturating_add(b) } else { sum }
}

impl SpotMeta {
    /// `100_000_000 + 10 * outcome + side` for an outcome pair, otherwise the pair number.
    #[inline]
    fn wire_spot(&self, spot: usize) -> u64 {
        let token = self.spot_infos[spot][0];
        if let Ok(Some((outcome, side))) = self.outcomes.side_of(token) {
            add_clamped(add_clamped(outcome.saturating_mul(10), side as u64), OUTCOME_BASE)
        } else {
            spot as u64
        }
    }
}

#[inline]
fn from_wire(n: u64) -> Asset {
    if n >= OUTCOME_BASE {
        Asset::Spot(n)
    } else if n < 10_000 {
        Asset::Perp(n)
    } else if n < 110_000 {
        Asset::Spot(n - 10_000)
    } else {
        Asset::Perp(n - 100_000)
    }
}

/// Target `0x46aac00` (558 B).
#[inline(never)]
pub fn asset_46aac00(id: u32, dexes: &Dexes, meta: &SpotMeta) -> Result<Asset, L1Err> {
    match from_wire(u64::from(id)) {
        Asset::Spot(n) => {
            let spot = spot_of(n, meta).ok_or(L1Err::TokenClosed)?;
            if meta.wire_spot(spot) != n {
                return Err(L1Err::TokenClosed);
            }
            Ok(Asset::Spot(spot as u64))
        }
        Asset::Perp(n) => {
            if let Ok(dex) = dexes.get((n / 10_000) as usize) {
                if ((n % 10_000) as usize) < dex.infos.len() {
                    return Ok(Asset::Perp(n));
                }
            }
            Err(L1Err::UnknownAsset(n))
        }
    }
}

/// State that holds the spot metadata and the perp dex table.
pub trait AssetTables {
    fn meta(&self) -> &SpotMeta;
    fn dexes(&self) -> &Dexes;
}

#[repr(C)]
pub struct Exchange { pub pad: [u64; 0x12], pub meta: SpotMeta, pub pad2: [u8; 0x7c0 - 0x90 - core::mem::size_of::<SpotMeta>()], pub dexes: Dexes }
#[repr(C)]
pub struct Exchange2 { pub pad: [u64; 0x12], pub meta: SpotMeta, pub pad2: [u8; 0x1330 - 0x90 - core::mem::size_of::<SpotMeta>()], pub dexes: Dexes }

impl AssetTables for Exchange {
    #[inline(always)]
    fn meta(&self) -> &SpotMeta { &self.meta }
    #[inline(always)]
    fn dexes(&self) -> &Dexes { &self.dexes }
}
impl AssetTables for Exchange2 {
    #[inline(always)]
    fn meta(&self) -> &SpotMeta { &self.meta }
    #[inline(always)]
    fn dexes(&self) -> &Dexes { &self.dexes }
}

/// Targets 0x2c4eed0 / 0x55bb950 (Exchange) and 0x55bba20 (Exchange2), 207 B each.
#[inline(never)]
pub fn perp_in_dex<E: AssetTables>(ex: &E, id: u32, dex: u64) -> Result<u64, L1Err> {
    let Asset::Perp(n) = asset_46aac00(id, ex.dexes(), ex.meta())? else {
        return Err(L1Err::SpotNotPerp);
    };
    if n / 10_000 != dex {
        return Err(L1Err::NoDex);
    }
    Ok(n)
}

#[inline(never)]
pub fn anchor() {
    black_box(perp_in_dex::<Exchange> as fn(&Exchange, u32, u64) -> Result<u64, L1Err>);
    black_box(perp_in_dex::<Exchange2> as fn(&Exchange2, u32, u64) -> Result<u64, L1Err>);
    black_box(spot_of as fn(u64, &SpotMeta) -> Option<usize>);
    black_box(asset_46aac00 as fn(u32, &Dexes, &SpotMeta) -> Result<Asset, L1Err>);
}
