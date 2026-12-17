//! `l1/src/perp_meta.rs` layout model shared by the reconstructed functions.
//!
//! Observed offsets: universe `Vec` at +0x00 (ptr +0x08, len +0x10), rows of
//! 0x20 B with the name `String` at +0x00 and `sz_decimals` at +0x1d, `pdi` at
//! +0x50. Field names are inferences.

/// Universe row (0x20 B).
#[repr(C)]
pub struct PerpAssetInfo {
    pub name: String,
    pub pad: [u8; 5],
    pub sz_decimals: u8,
    pub pad2: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<PerpAssetInfo>,
    pub pad: [u8; 0x38],
    pub pdi: usize,
}

impl PerpMeta {
    /// pdi.rs:32 -- global asset id of a local universe index.
    #[inline]
    pub(crate) fn asset(&self, local: usize) -> usize {
        self.pdi * 10_000 + local
    }

    /// perp_meta.rs:163 -- row of a global asset id (`pdi * 10_000 + local`).
    #[inline]
    pub(crate) fn info(&self, asset: usize) -> &PerpAssetInfo {
        let pdi = asset / 10_000;
        let local = asset % 10_000;
        if pdi == self.pdi { self.universe.get(local) } else { None }.unwrap()
    }

    /// perp_meta.rs:287 -- price decimals (`6 - sz_decimals`).
    #[inline]
    pub(crate) fn px_decimals(&self, asset: usize) -> u8 {
        6_u8 - self.info(asset).sz_decimals
    }
}
