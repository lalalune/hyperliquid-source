// SPDX-License-Identifier: MIT
//! Stand-ins for code of other crates of node #115. Bodies are opaque; only signatures, layouts and calls are modelled.
use errm::Error;
use std::hint::black_box;

#[macro_export]
macro_rules! opaque {
    ($($e:expr),*; $r:expr) => {{ $( black_box($e); )* if black_box(false) { panic!() } black_box($r) }};
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

pub enum Asset {
    Perp(usize),
    Spot(usize),
    Other(usize),
    Fourth(usize),
}
/// 0x46aac00
#[inline(never)]
pub fn resolve(id: u32, dexs: &Dexs, spot: &[u64; 16]) -> Result<Asset, Error> {
    opaque!(id, dexs, spot; Ok(Asset::Perp(id as usize)))
}

/// State of one perp DEX, 0x510 bytes.
#[repr(C)]
pub struct Dex {
    head: [u64; 0x378 / 8],
    /// Only its presence is read here.
    pub f378: Option<Vec<u64>>,
    tail: [u64; (0x510 - 0x390) / 8],
}
/// `l1/src/dex_registry/clearinghouses.rs`: the list of perp DEX states.
pub struct Dexs(pub Vec<Dex>);
impl Dexs {
    pub fn get(&self, dex: usize) -> &Dex {
        self.0.get(dex).ok_or(Error::E342).unwrap()
    }
}
