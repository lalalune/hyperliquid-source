//! ABI projections only. No callee behavior is claimed. The error layout follows
//! the MIT RE-007 charge probe. Row word zero supplies a test shortfall.
#![forbid(unsafe_code)]
#[derive(Debug)]
#[repr(u16)]
pub enum L1Error<T = String> {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    Limit(f64) = 0x175,
    NoCh = 0x156,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    B2(Box<dyn core::any::Any>) = 0xf0,
    S3(T) = 0x100,
    Last = 0x1a1,
}
pub type User = [u8; 20];
pub type Account = [u64; 15];
#[repr(C)]
pub struct Ch {
    pub head: [u64; 12],
    pub users: Vec<(User, Account)>,
    pub gap: [u64; 26],
    pub prices: [u64; 70],
    pub kind: i64,
    pub pad: [u64; 33],
    pub first: u64,
    pub second: u64,
    pub skip: [u64; 2],
    pub used: i64,
    pub tail: [u64; 12],
}
#[inline(never)]
pub fn shortfall(row: &Account, prices: &[u64; 70], ch: &Ch) -> u64 {
    std::hint::black_box((prices, ch));
    std::hint::black_box(row[0])
}
