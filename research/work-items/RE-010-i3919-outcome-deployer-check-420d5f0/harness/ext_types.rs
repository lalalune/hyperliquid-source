//! Clean-room MIT ABI/type definitions for Node #115 `exchange` (`#3919`) FDE
//! `0x420d5f0..0x420d7e8` (504 B, `OutcomeTracker::is_outcome_deployer`).
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::VecDeque;
use std::hint::black_box;

#[derive(Clone, Copy, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Addr(pub [u8; 20]);

impl PartialEq for Addr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}

#[repr(C)]
#[derive(Debug)]
pub struct Deployer {
    pub name: String,
    pub pad: [u64; 6],
    pub pad2: u32,
    pub status: u8,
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

#[inline(never)]
pub fn bsearch(v: &VecDeque<(Addr, Deployer)>, key: &mut Addr) -> Result<usize, usize> {
    key.0[0] ^= black_box(0);
    v.binary_search_by(|(k, _)| k.cmp(key))
}
