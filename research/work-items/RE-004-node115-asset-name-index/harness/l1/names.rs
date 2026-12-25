//! Asset name to asset number.
use crate::failure::Failure;
use crate::num::add_clamped;

const OUTCOME_BASE: u64 = 100_000_000;

/// The decimal number after the prefix, in canonical form. Spot pairs are `1..100_000_000`, outcomes start there.
#[inline]
fn index(rest: &str, spot: bool) -> Option<u64> {
    let n: u64 = rest.parse().ok()?;
    if spot && n == 0 {
        return None;
    }
    if n.to_string() != rest {
        return None;
    }
    let asset = if spot { n } else { add_clamped(n, OUTCOME_BASE) };
    #[cfg(not(neg_one_test))]
    let in_range = if spot { asset < OUTCOME_BASE } else { asset >= OUTCOME_BASE };
    #[cfg(neg_one_test)]
    let in_range = spot == (asset < OUTCOME_BASE);
    if in_range { Some(asset) } else { None }
}

/// Target `0x46aa760` (1,048 B).
#[cfg(not(neg_shared_error))]
#[inline(never)]
pub fn asset_from_name(name: &str) -> Result<u64, Failure> {
    if name == "PURR/USDC" {
        return Ok(0);
    }
    let (spot, rest) = if let Some(rest) = name.strip_prefix('@') {
        (true, rest)
    } else if let Some(rest) = name.strip_prefix('#') {
        (false, rest)
    } else {
        return Err(Failure::UnknownAssetName(name.to_string()));
    };
    index(rest, spot).ok_or_else(|| Failure::UnknownAssetName(name.to_string()))
}

#[cfg(neg_shared_error)]
#[inline(never)]
pub fn asset_from_name(name: &str) -> Result<u64, Failure> {
    if name == "PURR/USDC" {
        return Ok(0);
    }
    let unknown = || Failure::UnknownAssetName(name.to_string());
    let (spot, rest) = if let Some(rest) = name.strip_prefix('@') {
        (true, rest)
    } else if let Some(rest) = name.strip_prefix('#') {
        (false, rest)
    } else {
        return Err(unknown());
    };
    index(rest, spot).ok_or_else(unknown)
}
