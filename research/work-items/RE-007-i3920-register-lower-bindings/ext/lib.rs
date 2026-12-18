//! Stand-in dependency crate: L1Error drop shape, clearinghouse layout and the cross-crate resolve callee (GOT 0x64e7b78).
#![allow(dead_code)]
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    UnknownPdi = 0x156,
    NameTooLong(usize) = 0x158,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    V2(Vec<u64>, String) = 0x50,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(String) = 0x100,
    Last = 0x1a1,
}
#[repr(C)]
pub struct Ch { _p0: [u8; 0x58], pub f58: u64, _p1: [u8; 0x510 - 0x60] }
pub struct Sub { pub a: [u64; 4] }
#[inline(never)]
pub fn resolve(s: &Sub, x: u64, name: &String) -> Result<u64, L1Error> { core::hint::black_box((s, x, name)); Err(L1Error::Last) }

impl Ch {
    /// Synthetic data for caller projection tests; not a node runtime fixture.
    pub fn fixture(f58: u64) -> Self {
        Self { _p0: [0; 0x58], f58, _p1: [0; 0x510 - 0x60] }
    }
}
