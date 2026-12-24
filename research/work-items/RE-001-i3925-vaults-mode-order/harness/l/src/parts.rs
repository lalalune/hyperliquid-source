use crate::map::L1Map;
use i3925mb::*;
use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode { M0, M1, M2, M3, M4, M5, M6, M7 }
#[derive(Clone, Copy)]
pub enum Px { A(u64), B(u64), C(u64) }
#[repr(C)]
pub struct Tables(pub [u64; 0x400 / 8]);
/// Captures of the price selection.
#[repr(C)]
pub struct PxCtx<'a> { pub tables: &'a Tables, pub user: &'a User, pub asset: &'a u64 }
pub struct Taker<'a> {
    pub time: Time,
    pub user: User,
    pub asset: u64,
    pub px: Px,
    pub limit: Option<u64>,
    pub special: bool,
    pub tables: &'a Tables,
    pub other: &'a Other,
    pub zero: u64,
}
#[repr(C)]
pub struct Other(pub [u64; 4]);
#[repr(C)]
pub struct Books(pub [u64; 11]);
/// Result of the match, 0x108 bytes, followed by the totals.
#[repr(C)]
pub struct Fill {
    pub first: Option<u64>,
    pub words: [u64; 0xa0 / 8],
    pub levels: L1Map<u64, [u64; 4]>,
    pub wordsd0: [u64; 0x38 / 8],
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Totals {
    pub total: u64,
    pub notional: u64,
}
const _: () = {
    assert!(std::mem::size_of::<Fill>() == 0x108);
    assert!(std::mem::offset_of!(Fill, levels) == 0xb0);
    assert!(std::mem::size_of::<Result<Option<(Fill, Totals)>, Small>>() == 0x118);
};
