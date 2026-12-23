// SPDX-License-Identifier: MIT
//! Data layouts and callee boundaries for info-api Batch 2 (node #115).
#![forbid(unsafe_code)]
use std::hint::black_box;

pub type Address = [u8; 20];
pub type Dex510 = [u64; 162]; // 0x510 bytes

#[repr(C)]
pub struct State {
    pub opaque: [u64; 138],
    pub chain: Box<Chain>,
    pub tail: [u64; 3],
}

#[repr(C)]
pub struct Chain {
    pub p0: [u8; 0x90],
    pub f90: u64,
}

#[repr(C)]
pub struct State6f0 {
    pub data: [u64; 8],
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Enum5 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Val48 {
    pub a: [u8; 20],
    pub tag: Enum5,
    pub b: [u8; 27],
}

pub struct ReplyA8 {
    pub p: [sampler::Part; 2],
    pub rest: [u64; 19],
}

#[inline(always)]
fn any<T>() -> T {
    assert!(black_box(true));
    black_box(None::<T>).unwrap()
}

#[inline(never)]
pub fn reader_24a61a0<'a>(mut s: &'a State6f0, mut key: &u64) -> Option<&'a Val48> {
    black_box((&mut s, &mut key));
    any()
}

#[inline(never)]
pub fn reader_spot_chs(mut user: Address, mut c: &Chain, mut flag: bool) -> ReplyA8 {
    black_box((&mut user, &mut c, &mut flag));
    any()
}
