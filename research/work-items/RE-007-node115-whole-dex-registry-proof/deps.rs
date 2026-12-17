// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
// ABI stand-ins only. Error layout adapted from the MIT RE-007-i3920-dex-registry-clearinghouses-wave1 ext.rs.

pub struct User(pub [u64; 15]);
#[inline(never)]
pub fn shortfall(user: &User, oracle: &[u64; 3], _h: &[u64; 12]) -> i64 {
    std::hint::black_box((user, oracle));
    0
}
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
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
    Limit(f64) = 0x175,
    Last = 0x1a1,
}
