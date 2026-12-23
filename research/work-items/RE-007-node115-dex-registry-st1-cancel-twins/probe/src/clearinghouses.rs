use crate::err::L1Err;
use crate::oracle::Oracle;
use crate::perp_dex::PerpDexes;
#[repr(C)]
pub struct Clearinghouse { pub pad0: [u8; 0x50], pub idx: usize, pub pad0b: [u8; 0x148 - 0x58], pub oracle: Oracle, pub pad1: [u8; 0x510 - 0x160] }
pub struct Clearinghouses(pub Vec<Clearinghouse>);
impl Clearinghouses {
    pub fn get(&self, dex: usize) -> &Clearinghouse {
        self.0.get(dex).ok_or(L1Err::UnknownPdi).unwrap()
    }
}
#[repr(C)]
pub struct Head {
    #[cfg(st_a)]
    pub pad: [u8; 0x1330],
    #[cfg(not(st_a))]
    pub pad: [u8; 0x7c0],
}
#[repr(C)]
pub struct St2 {
    pub head: Head,
    pub chs: Clearinghouses,
    pub pad1: [u8; 0x4540 - 0x1348],
    #[cfg(not(fee_plain))]
    pub fee: core::cell::Cell<u64>,
    #[cfg(fee_plain)]
    pub fee: u64,
    pub pad2: [u8; 0x4630 - 0x4548],
    pub pds: PerpDexes,
    pub spot_books: crate::ucancel::SpotBooks,
    pub spot_extra: crate::ucancel::SpotExtra,
    pub pad3: [u8; 0x10],
}
