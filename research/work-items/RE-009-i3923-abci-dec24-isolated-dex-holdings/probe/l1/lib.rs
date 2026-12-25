//! Types behind the holdings rows. Offsets are observed; names follow `scan::holding` (0x2a91740) of
//! RE-004-i3908-b10-cap-count-scan-and-amount, which this file adapts (MIT).
pub mod asset;
mod deployer;
mod perp_meta;

pub type User = [u8; 20];
pub type Row = (User, Vec<(usize, i64)>);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    A,
    B,
    C,
}

#[repr(C)]
pub struct PerpInfo {
    pub name: String,
    pub table: u32,
    pub only_isolated: bool, // +0x1c
    pub sz_decimals: u8,
}

#[repr(C)]
pub struct Deployer {
    pub pad00: [u64; 14],
    pub user: User, // +0x70
}

#[repr(C)]
pub struct Dex {
    pub infos: Vec<PerpInfo>, // +0x00
    pub pad18: [u64; 7],
    pub index: usize, // +0x50
    pub pad58: [u64; 100],
    pub deployed: Option<String>, // +0x378
    pub pad390: [u64; 34],
    pub deployer: Box<Deployer>, // +0x4a0
    pub pad4a8: [u64; 12],
    pub pad508: u8,
    pub mode: u8, // +0x509
}

/// Class of an account, the last field of the 0x40-byte map value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Class {
    C0,
    C1,
    C2,
    C3,
    C4,
}

pub struct Account(pub [u64; 7], pub u32, pub Class);

#[repr(C)]
pub struct Switches {
    pub pad000: [u64; 41],
    pub skip_c4: bool,    // +0x148
    pub skip_others: bool, // +0x149
}

const _: () = {
    assert!(size_of::<Dex>() == 0x510 && std::mem::offset_of!(Dex, mode) == 0x509);
    assert!(size_of::<Account>() == 0x40 && size_of::<PerpInfo>() == 0x20);
};

impl Switches {
    /// The flag is tested before the class; the other order ends in two branches instead of one.
    #[inline]
    pub fn skips(&self, class: Class) -> bool {
        if class == Class::C4 { self.skip_c4 } else { self.skip_others || class < Class::C2 }
    }
}

impl Dex {
    pub fn is_deployer(&self, user: &User) -> bool {
        self.index < 110 && self.deployed.is_some() && self.deployer.is(*user)
    }

    pub fn assets(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.infos.len()).map(|index| asset::pdi::encode(self.index, index))
    }
}

unsafe extern "Rust" {
    fn net_value(dex: &Dex, user: &User, what: u32, mode: u8) -> i64;
}

/// External contract of 0x447c3b0, reached through the GOT.
#[inline(never)]
pub fn amount(dex: &Dex, user: &User, what: u32, mode: u8) -> i64 {
    unsafe { net_value(dex, user, what, mode) }
}

/// Instantiate the vector growth upstream: #115 reaches it through the GOT.
pub fn push(rows: &mut Vec<Row>, row: Row) {
    rows.push(row)
}
