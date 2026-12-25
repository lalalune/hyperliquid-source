//! Spot metadata (node 115 file l1/src/spot_meta.rs). Only the token lookup is recovered:
//! node 115 reports its unwrap at l1/src/spot_meta.rs:119:33, the line and column below.

/// Token row (0x158-byte stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],           // +0x00
    pub name: String,              // +0x30
    pub pad48: [u8; 0x158 - 0x48], // +0x48
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<[u64; 4]>,   // +0x00
    pub token_infos: Vec<TokenInfo>, // +0x18
}

//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
impl SpotMeta {
    /// #115 reports a missing row at l1/src/spot_meta.rs:119:33.
    pub fn token(&self, i: usize) -> &TokenInfo {
        self.token_infos.get(i).unwrap()
    }
}
