#![forbid(unsafe_code)]
//! Perp asset-name resolution using the `Pdi * 10_000 + index` asset encoding
//! (`l1/src/asset/pdi.rs:32:14`).

use std::hint::black_box;

use crate::err::L1Err;

/// Asset row (32 B stride) with its name at `+0x00`.
#[repr(C)]
pub struct AssetInfo {
    pub name: String,
    pub rest: u64,
}

#[repr(C)]
pub struct PerpUniverse {
    pub asset_infos: Vec<AssetInfo>, // +0x00
    pub pad18: [u64; 7],             // +0x18..+0x50
    pub pdi: usize,                  // +0x50
}

impl PerpUniverse {
    #[inline]
    fn asset(&self, index: usize) -> usize {
        crate::asset::pdi::encode(self.pdi, index)
    }
}

/// Target `0x421a8b0` (284 B): linear name lookup returning the encoded asset,
/// or error `0x68` owning the unknown name. The encoding is evaluated (and
/// overflow-checked) for every visited row, before the name comparison.
#[inline(never)]
pub(crate) fn asset_by_name_421a8b0(name: &str, universe: &PerpUniverse) -> Result<usize, L1Err> {
    for (index, info) in universe.asset_infos.iter().enumerate() {
        let asset = universe.asset(index);
        if name == info.name {
            return Ok(asset);
        }
    }
    Err(L1Err::UnknownAssetName(name.to_string()))
}

#[inline(never)]
pub fn anchor() {
    black_box(asset_by_name_421a8b0 as fn(&str, &PerpUniverse) -> Result<usize, L1Err>);
}
