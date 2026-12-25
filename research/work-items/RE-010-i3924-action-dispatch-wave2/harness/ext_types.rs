#![forbid(unsafe_code)]
#![allow(dead_code)]

#[derive(Clone, Copy, Eq, PartialOrd, Ord, Debug)]
pub struct Addr(pub [u8; 20]);

impl PartialEq for Addr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum VenueStatus {
    Pending = 0,
    Active = 1,
    Disabled = 2,
}

#[repr(C)]
#[derive(Debug)]
pub struct Deployer {
    pub name: String,
    pub pad: [u64; 6],
    pub pad2: u32,
    pub status: VenueStatus,
    pub pad3: [u8; 3],
}

#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    CustomStr(&'static str) = 0x191,
    Last = 0x1a1,
}
