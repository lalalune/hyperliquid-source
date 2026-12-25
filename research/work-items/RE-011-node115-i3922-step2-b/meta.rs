// SPDX-License-Identifier: MIT
pub type Address = [u8; 20];

#[repr(C, align(8))]
pub struct Token {
    pub head: [u8; 0x12c],
    pub contract: Option<Address>,
    pub tail: [u8; 23],
}

#[repr(C)]
pub struct Meta {
    pub head: [u64; 16],
    pub native: Option<u64>,
    pub more: [u64; 3],
    pub tokens: Vec<Token>,
}
