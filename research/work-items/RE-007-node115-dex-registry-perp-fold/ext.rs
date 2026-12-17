//! Stand-in dependency crate: L1Error drop shape, input/output layouts and the cross-crate callee (GOT 0x64e6c68).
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
pub struct Perp { _p0: [u8; 0x50], pub pdi: usize, _p1: [u8; 0x378-0x58], pub f378: i64, _p2: [u8; 0x4a0-0x380], pub f4a0: u64, _p3: [u8; 0x510-0x4a8] }
#[repr(C)]
pub struct Inner { pub a: [u64; 0x3d] }
#[repr(C)]
pub struct Ent { _p: [u8; 0x18], pub inner: Inner }
#[repr(C)]
pub struct Big { _p: [u8; 0x1330], pub perps: Vec<Perp>, _q: [u8; 0x4630-0x1348], pub v: Vec<Ent> }
pub struct Y { pub s: String, pub rest: [u64; 31] }
#[inline(never)]
pub fn mk(x: u64, p: &Perp, e: &Inner) -> Option<Y> { core::hint::black_box((x, p, e)); None }
