#![forbid(unsafe_code)]
//! Display names of assets.

use std::hint::black_box;

use crate::err::L1Err;
use crate::meta::PerpMeta;

#[derive(Clone, Copy)]
pub enum Asset {
    Perp(usize),
    Spot(usize),
}

/// Boundary argument of `0x64e5a60`, at `+0xd8`.
#[repr(C)]
pub struct Outcomes(pub [u64; 4]);

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Side {
    First = 0,
    Second = 1,
}

/// One-byte error payload, as stored by the lookup at `+0x00`.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum LookupErr {
    Two = 2,
    Four = 4,
}

/// Boundary for the GOT slot `0x64e5a60` (body not modelled).
#[inline(never)]
pub fn outcome_of_token(table: &Outcomes, token: usize) -> Result<Option<(u64, Side)>, LookupErr> {
    black_box((table, token));
    black_box(Ok(None))
}

fn add_clamped(a: u64, b: u64) -> u64 {
    let (sum, overflowed) = a.overflowing_add(b);
    if overflowed { a.saturating_add(b) } else { sum }
}

/// Dex row (0x510 B).
#[repr(C)]
pub struct Dex {
    pub meta: PerpMeta,
    pub pad58: [u64; 151],
}

pub struct Dexes(pub Vec<Dex>);

impl Dexes {
    pub fn get(&self, pdi: usize) -> Result<&Dex, L1Err> {
        self.0.get(pdi).ok_or(L1Err::UnknownDex)
    }

    pub fn dex(&self, pdi: usize) -> &Dex {
        self.get(pdi).unwrap()
    }
}

const SPOT: char = '@';
const OUTCOME: char = '#';

/// Boundary for `0x46aa470` (body not claimed; this form is 223 B, the target 246 B).
#[inline(never)]
pub(crate) fn spot_name_46aa470(spot: u64) -> String {
    if spot == 0 {
        "PURR/USDC".to_string()
    } else if spot < 100_000_000 {
        format!("{}{}", SPOT, spot)
    } else {
        format!("{}{}", OUTCOME, spot - 100_000_000)
    }
}

#[repr(C)]
pub struct Spot {
    pub pad00: [u64; 18],
    pub infos: Vec<[usize; 4]>, // +0x90
    pub pada8: [u64; 6],
    pub outcomes: Outcomes, // +0xd8
}

impl Spot {
    fn name(&self, spot: usize) -> String {
        let token = self.infos[spot][0];
        let spot = if let Ok(Some((outcome, side))) = outcome_of_token(&self.outcomes, token) {
            add_clamped(add_clamped(outcome.saturating_mul(10), side as u64), 100_000_000)
        } else {
            spot as u64
        };
        spot_name_46aa470(spot)
    }
}

#[inline(always)]
fn name(spot: &Spot, dexes: &Dexes, asset: Asset) -> String {
    match asset {
        Asset::Spot(index) => spot.name(index),
        Asset::Perp(asset) => {
            let mut name = String::new();
            if let Some(info) = dexes.dex(asset / 10_000).meta.get(asset) {
                name = info.name.clone();
            }
            name
        },
    }
}

#[repr(C)]
pub struct StateA {
    pub spot: Spot,
    pub pad: [u64; 583],
    pub dexes: Dexes, // +0x1330
}

#[repr(C)]
pub struct StateB {
    pub spot: Spot,
    pub pad: [u64; 217],
    pub dexes: Dexes, // +0x7c0
}

/// Target `0x2c6eed0` (467 B).
#[inline(never)]
pub fn asset_name_2c6eed0(state: &StateA, asset: Asset) -> String {
    name(&state.spot, &state.dexes, asset)
}

/// Target `0x2c6f0b0` (467 B).
#[inline(never)]
pub fn asset_name_2c6f0b0(state: &StateB, asset: Asset) -> String {
    name(&state.spot, &state.dexes, asset)
}

#[inline(never)]
pub fn anchor() {
    black_box(outcome_of_token as fn(&Outcomes, usize) -> Result<Option<(u64, Side)>, LookupErr>);
    black_box(spot_name_46aa470 as fn(u64) -> String);
    black_box(asset_name_2c6eed0 as fn(&StateA, Asset) -> String);
    black_box(asset_name_2c6f0b0 as fn(&StateB, Asset) -> String);
}
