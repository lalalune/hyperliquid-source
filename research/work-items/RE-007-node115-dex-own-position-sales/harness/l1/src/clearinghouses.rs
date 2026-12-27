// SPDX-License-Identifier: MIT
//! `l1/src/dex_registry/clearinghouses.rs`: the list of perp DEX states.
use errm::Error;

/// State of one perp DEX, 0x510 bytes.
#[repr(C)]
pub struct Dex {
    pub meta: [u64; 0x510 / 8],
}
pub struct Dexs(pub Vec<Dex>);

impl Dexs {
    pub fn get(&self, dex: usize) -> &Dex {
        self.0.get(dex).ok_or(Error::E342).unwrap()
    }
}
