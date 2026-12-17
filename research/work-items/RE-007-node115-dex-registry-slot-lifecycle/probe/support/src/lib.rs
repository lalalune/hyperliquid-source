//! Stand-in types and external callees for RE-007-node115-dex-registry-slot-lifecycle (MIT).
//! Only layouts, signatures, and unwind/mutability properties affect the caller machine code.
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[derive(Debug)]
#[repr(u16)]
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
    Custom(String) = 0xf0,
    S3(String) = 0x100,
    PdiMismatch = 0x194,
    Last = 0x1a1,
}

pub type Dynb = Box<dyn std::any::Any>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User(pub [u8; 20]);

#[repr(C)]
pub struct Hip3SchemaBox {
    pub _pad: [u8; 0x70],
    pub deployer: User,
}

#[repr(C)]
pub struct Hip3Inner {
    pub niche_vec: Vec<u8>,
    pub _p0: [u8; 0x468 - 0x378 - 24],
    pub disabled_state: u8,
    pub _p1: [u8; 0x4a0 - 0x469],
    pub schema: Box<Hip3SchemaBox>,
    pub _p2: [u8; 0x510 - 0x4a8],
}

pub enum MainOrHip3 {
    Main,
    Hip3(Hip3Inner),
}

#[repr(C)]
pub struct Ch {
    pub a: Vec<String>,
    pub b: Dynb,
    pub c: Vec<Vec<u64>>,
    _p_pre: [u8; 0x50 - 0x40],
    pub pdi: usize,
    pub d: String,
    _p0: [u8; 0x1a0 - 0x70],
    pub f1a0: [u8; 0x40],
    _p1: [u8; 0x378 - 0x1e0],
    pub meta: MainOrHip3,
}

#[repr(C)]
pub struct Pd {
    pub a: Vec<String>,
    pub b: Dynb,
    pub c: Vec<Vec<u64>>,
    pub d: String,
    _p: [u8; 0x200 - 0x58],
}

#[repr(C)]
pub struct NewCh {
    pub pd: Pd,
    pub ch: Ch,
}

pub struct Pds {
    pub v: Vec<Pd>,
}
pub struct Chs {
    pub v: Vec<Ch>,
}
pub struct Reg<'a> {
    pub pds: &'a mut Pds,
    pub chs: &'a mut Chs,
}

#[repr(C)]
pub struct RegArg {
    pub s1: String,
    pub s2: String,
    pub tail: u64,
}

pub struct Meta {
    pub a: u8,
    pub b: u8,
}

#[derive(Clone, Copy)]
pub enum Enum3 {
    A,
    B,
    C,
}

pub struct ConfigPatch {
    pub e: Option<Enum3>,
    pub a: Option<u64>,
    pub b: Option<f64>,
    pub c: Option<bool>,
    pub d: Option<bool>,
}

pub struct SetInput<'a> {
    pub xy: [u64; 2],
    pub asset: &'a usize,
}

#[repr(C)]
pub struct AssetSet {
    pub w: [u64; 4],
}

#[inline(never)]
pub fn apply_config(target: &mut [u8; 0x40], patch: ConfigPatch, set: AssetSet) {
    if std::hint::black_box((target as *mut _, &patch as *const _, &set as *const _)).0 as usize == 7 {
        panic!();
    }
}

#[inline(never)]
pub fn grow_helpers(chs: &mut Chs, ch: Ch, pds: &mut Pds, pd: Pd) {
    chs.v.push(ch);
    pds.v.push(pd);
}
