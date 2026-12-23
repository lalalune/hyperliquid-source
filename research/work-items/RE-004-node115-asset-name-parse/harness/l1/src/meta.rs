#![forbid(unsafe_code)]
//! Perp metadata of one dex.

/// Perp asset row (32 B).
#[repr(C)]
pub struct PerpInfo {
    pub name: String,        // +0x00
    pub table: u32,          // +0x18
    pub only_isolated: bool, // +0x1c
    pub sz_decimals: u8,     // +0x1d
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub infos: Vec<PerpInfo>, // +0x00
    pub pad18: [u64; 7],
    pub pdi: usize, // +0x50
}

impl PerpMeta {
    pub fn get(&self, asset: usize) -> Option<&PerpInfo> {
        let (pdi, index) = (asset / 10_000, asset % 10_000);
        if pdi == self.pdi { self.infos.get(index) } else { None }
    }

    pub fn info(&self, asset: usize) -> &PerpInfo {
        self.get(asset).unwrap()
    }
}
