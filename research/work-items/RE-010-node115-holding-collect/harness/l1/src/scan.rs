#![forbid(unsafe_code)]
//! Find a dex whose assets are all isolated and that holds a positive amount.

use std::hint::black_box;

pub type User = [u8; 20];

#[repr(C)]
pub struct PerpInfo {
    pub name: String,        // +0x00
    pub table: u32,          // +0x18
    pub only_isolated: bool, // +0x1c
    pub sz_decimals: u8,     // +0x1d
    pub pad1e: [u8; 2],
}

#[repr(C)]
pub struct Deployer {
    pub pad00: [u64; 14],
    pub user: User, // +0x70
}

#[repr(C)]
pub struct Dex {
    pub infos: Vec<PerpInfo>,        // +0x00
    pub pad18: [u64; 7],             // +0x18
    pub pdi: usize,                  // +0x50
    pub pad58: [u64; 100],           // +0x58
    pub deployed: Option<String>,    // +0x378
    pub pad390: [u64; 34],           // +0x390
    pub deployer: Box<Deployer>,     // +0x4a0
    pub pad4a8: [u64; 12],           // +0x4a8
    pub pad508: u8,
    pub mode: u8, // +0x509
}

impl Dex {
    fn is_deployer(&self, user: &User) -> bool {
        self.pdi < 110 && self.deployed.is_some() && self.deployer.is(*user)
    }

    fn assets(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.infos.len()).map(|index| crate::asset::pdi::encode(self.pdi, index))
    }
}

/// Boundary for the GOT slot `0x64e7178` (body not modelled).
#[inline(never)]
pub fn amount(dex: &Dex, user: &User, what: u32, mode: u8) -> i64 {
    black_box((dex as *const _ as usize, user, what, mode));
    black_box(1)
}

/// Kept in its own module: the target copies the user before comparing it.
pub mod deployer {
    use super::{Deployer, User};
    impl Deployer {
        pub fn is(&self, user: User) -> bool {
            self.user == user
        }
    }
}

pub struct Captured<'a> {
    pub kind: &'a u8,
    pub user: &'a User,
}

/// Target `0x2a91740` (423 B).
#[inline(never)]
pub fn holding_2a91740(captured: &&Captured<'_>, dex: &Dex) -> Option<(usize, u64)> {
    let &Captured { kind, user } = *captured;
    if *kind == 2 && dex.is_deployer(user) {
        return None;
    }
    if dex.assets().any(|asset| !dex.info(asset).only_isolated) {
        return None;
    }
    let held = amount(dex, &{ *user }, 4, dex.mode);
    (held > 0).then_some((dex.pdi, held as u64))
}

/// Target 0x235b080 (496 B): Vec::from_iter of the filter_map over the dexes.
#[inline(never)]
pub fn holdings_235b080<'a>(dexes: &[Dex], kind: &'a u8, user: &'a User) -> Vec<(usize, u64)> {
    dexes
        .iter()
        .filter_map(move |dex| {
            if *kind == 2 && dex.is_deployer(user) {
                return None;
            }
            if dex.assets().any(|asset| !dex.info(asset).only_isolated) {
                return None;
            }
            let held = amount(dex, &{ *user }, 4, dex.mode);
            (held > 0).then_some((dex.pdi, held as u64))
        })
        .collect()
}

#[inline(never)]
pub fn anchor() {
    black_box(holdings_235b080 as fn(&[Dex], &u8, &User) -> Vec<(usize, u64)>);
    black_box(amount as fn(&Dex, &User, u32, u8) -> i64);
    black_box(holding_2a91740 as fn(&&Captured<'_>, &Dex) -> Option<(usize, u64)>);
}
