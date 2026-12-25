//! Perp metadata lookups (node 115 file l1/src/perp_meta.rs).
//!
//! Node 115 reports the asset lookup unwrap at l1/src/perp_meta.rs:163:38. The impl block below
//! puts it on that line and column (set by padding); the other lines of that file are not
//! recovered.

#[repr(C)]
pub struct Asset {
    prefix: [u8; 29],
    pub(crate) decimals: u8,
    tail: [u8; 2],
}
#[repr(C)]
pub struct Meta {
    assets: Vec<Asset>,
    pad: [u64; 7],
    dex: u64,
}
impl Meta {
    #[inline]
    pub(crate) fn get(&self, asset: u64) -> Option<&Asset> {
        if asset / 10_000 == self.dex {
            self.assets.get((asset % 10_000) as usize)
        } else {
            None
        }
    }
}

































































































































impl Meta {
    #[inline]
    pub fn info(&self, asset: u64) -> &Asset {

        self.get(asset)
                                    .unwrap()
    }
}
