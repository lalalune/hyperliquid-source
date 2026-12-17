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
pub struct Named { _p: [u8; 0x50], pub pdi: usize }
pub enum Tri { A(String), B, C }
#[repr(C)]
pub struct Clearinghouse { _p0: [u8; 0x378], pub f378: i64, _p1: [u8; 0x408 - 0x380], pub f408: Tri, _p2: [u8; 0x510 - 0x420] }
pub struct Chs(pub Vec<Clearinghouse>);
#[inline(never)]
pub fn get_by_name<'a>(c: &'a Chs, name: &str) -> Result<&'a Named, L1Error> {
    core::hint::black_box((c, name)); Err(L1Error::Last)
}
