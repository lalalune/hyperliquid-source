//! Perp asset table. Line numbers and columns of the panicking expressions are the node's.

/// 32-byte asset row.
#[repr(C)]
pub struct AssetInfo {
    pub head: [u8; 0x1d],
    pub sz_decimals: u8,
    pub tail: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub universe: Vec<AssetInfo>,
    pub pad: [u64; 7],
    pub dex: u64,
}

impl PerpMeta {
    #[inline]
    fn get(&self, asset: u64) -> Option<&AssetInfo> {
        if asset / 10_000 == self.dex { self.universe.get((asset % 10_000) as usize) } else { None }
    }

    #[inline]
    pub fn sz_decimals(&self, asset: u64) -> u8 {
        self.info(asset).sz_decimals
    }





































































































































    #[inline]
    fn info(&self, asset: u64) -> &AssetInfo {
        self.get(asset)              .unwrap()
    }
























































































































    #[inline]
    pub fn px_decimals(&self, asset: u64) -> u8 {
                           6 - self.info(asset).sz_decimals
    }
}
