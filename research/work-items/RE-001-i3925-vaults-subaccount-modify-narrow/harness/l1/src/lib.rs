#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod err;
pub mod hash;
pub mod map;
pub mod sub_account;
pub mod vault;

/// 20-byte account address.
pub type User = [u8; 20];

#[inline(never)]
pub fn anchor_all() {
    sub_account::anchor();
    vault::anchor();
}
