#![forbid(unsafe_code)]
//! Price precision of spot pairs (`l1/src/spot_meta.rs`) and perp assets
//! (`l1/src/perp_meta.rs`).

/// Spot pair row (32 B): `[base_token, quote_token]` at `+0x00..+0x10`.
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub sz_decimals: u8,           // +0x48
    pub wei_decimals: u8,          // +0x49
    pub pad4a: [u8; 0x158 - 0x4a], // +0x4a
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

fn token(tokens: &[TokenInfo], index: usize) -> &TokenInfo {
    tokens.get(index).unwrap()
}

impl SpotMeta {
    /// Quote wei decimals minus base size decimals.
    pub fn px_decimals(&self, spot: usize) -> u8 {
        let info = &self.spot_infos[spot];
        let tokens = &self.token_infos[..];
        let [base, quote] = info.tokens;
        let wei_decimals = token(tokens, quote).wei_decimals;
        wei_decimals - token(tokens, base).sz_decimals
    }
}

/// Perp asset row (32 B).
#[repr(C)]
pub struct PerpInfo {
    pub name: String,    // +0x00
    pub word18: u32,     // +0x18
    pub byte1c: u8,      // +0x1c
    pub sz_decimals: u8, // +0x1d
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct PerpMeta {
    pub infos: Vec<PerpInfo>, // +0x00
    pub pad18: [u64; 7],
    pub pdi: usize, // +0x50
}

impl PerpMeta {
    fn info(&self, asset: usize) -> &PerpInfo {
        let (pdi, index) = (asset / 10_000, asset % 10_000);
        (if pdi == self.pdi { self.infos.get(index) } else { None }).unwrap()
    }

    /// Six minus size decimals.
    pub fn px_decimals(&self, asset: usize) -> u8 {
        6 - self.info(asset).sz_decimals
    }
}
