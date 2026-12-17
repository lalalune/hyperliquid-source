#![forbid(unsafe_code)]
//! Wire name of a spot pair whose base token may be an outcome token.

use std::hint::black_box;

use crate::spot_meta::SpotMeta;

const OUTCOME_ASSET_BASE: u64 = 100_000_000;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum OutcomeSide {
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

/// Exported (GOT-called) callee boundary for `0x3c087b0` (body not modelled).
#[inline(never)]
pub fn outcome_of_token(table: &[u64; 9], token: usize) -> Result<Option<(u64, OutcomeSide)>, LookupErr> {
    black_box((table, token));
    black_box(Ok(None))
}

/// Local callee boundary for `0x46aa470` (body not modelled).
#[inline(never)]
pub(crate) fn spot_wire_name(id: u64) -> String {
    black_box(id);
    String::new()
}

fn add_clamped(a: u64, b: u64) -> u64 {
    let (sum, overflowed) = a.overflowing_add(b);
    if overflowed {
        a.saturating_add(b)
    } else {
        sum
    }
}

/// Target `0x45274c0` (179 B): name from `100_000_000 + 10 * outcome + side`
/// for an outcome base token, otherwise from the spot index itself.
#[inline(never)]
pub fn spot_name_45274c0(spot: usize, meta: &SpotMeta) -> String {
    let base = meta.spot(spot).tokens[0];
    let id = if let Ok(Some((outcome, side))) = outcome_of_token(&meta.outcomes, base) {
        add_clamped(add_clamped(outcome.saturating_mul(10), side as u64), OUTCOME_ASSET_BASE)
    } else {
        spot as u64
    };
    spot_wire_name(id)
}

#[inline(never)]
pub fn anchor() {
    black_box(outcome_of_token as fn(&[u64; 9], usize) -> Result<Option<(u64, OutcomeSide)>, LookupErr>);
    black_box(spot_wire_name as fn(u64) -> String);
    black_box(spot_name_45274c0 as fn(usize, &SpotMeta) -> String);
}
