//! Asset numbering helpers. They sit outside the callbacks' codegen unit, and
//! `is_outcome` keeps a call so that only ThinLTO inlines it.
#![forbid(unsafe_code)]
use clearinghouses::Clearinghouses;
use errors::NodeError;

pub const ASSETS_PER_DEX: u64 = 10_000;

#[repr(C)]
pub struct SpotAssets {
    pub pairs: Vec<[u64; 4]>,
}
pub enum Market {
    Perp(u64),
    Spot(usize),
}

pub fn is_outcome(asset: u32) -> bool {
    asset >= 100_000_000 && [0u32, 1].contains(&((asset - 100_000_000) % 10))
}
pub fn split(asset: u64) -> (usize, usize) {
    (
        (asset / ASSETS_PER_DEX) as usize,
        (asset % ASSETS_PER_DEX) as usize,
    )
}

pub fn check_perp(asset: u64, dexes: &Clearinghouses) -> Result<(), NodeError> {
    let (dex, index) = split(asset);
    if let Ok(dex) = dexes.get(dex) {
        if index < dex.asset_count {
            return Ok(());
        }
    }
    Err(NodeError::UnknownPerpAsset(asset))
}

#[inline(never)]
fn spot_index(asset: u64, spot: &SpotAssets) -> Option<usize> {
    spot.pairs.iter().position(|pair| pair[0] == asset)
}

/// Shape of `0x46aac00`; its body is not matched here.
#[inline(never)]
pub fn resolve(asset: u32, dexes: &Clearinghouses, spot: &SpotAssets) -> Result<Market, NodeError> {
    if asset >= 100_000_000 {
        let index = spot_index(asset as u64, spot).ok_or(NodeError::NotSpotAsset)?;
        return Ok(Market::Spot(index));
    }
    check_perp(asset as u64, dexes)?;
    Ok(Market::Perp(asset as u64))
}
