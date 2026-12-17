#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Stand-in dependency crate modeling the #115 L1Error drop/tag layout,
//! Clearinghouse (`0x510` B) field offsets, and cross-crate resolution callees
//! for `l1/src/dex_registry/clearinghouses.rs` (Issue #3920).

#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    V2(Vec<u64>, String) = 0x50,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    UnknownPdi = 0x156,
    NameTooLong(usize) = 0x158,
    Last = 0x1a1,
}

pub enum OptB {
    A(String),
    B,
    C,
}

#[repr(C)]
pub struct Ch {
    pub _p0: [u8; 0x58],
    pub f58: u64,
    pub _p1: [u8; 0x378 - 0x60],
    pub opt_a: Option<String>,
    pub _p2: [u8; 0x408 - 0x390],
    pub opt_b: Option<OptB>,
    pub _p3: [u8; 0x510 - 0x420],
}

#[repr(C)]
pub struct DexEntry {
    pub _p: [u8; 0x50],
    pub pdi: usize,
}

#[repr(C)]
pub struct Sub {
    pub a: [u64; 4],
}

#[inline(never)]
pub fn resolve(s: &Sub, x: u64, name: &String) -> Result<u64, L1Error> {
    core::hint::black_box((s, x, name));
    Err(L1Error::Last)
}

#[inline(never)]
pub fn resolve_dex_name<'a>(chs: &'a Vec<Ch>, name: &str) -> Result<&'a DexEntry, L1Error> {
    core::hint::black_box((chs, name));
    Err(L1Error::Last)
}
