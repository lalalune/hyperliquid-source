//! Clean-room MIT ABI/type definitions for Node #115 outcome deployer registration
//! (`0x55da6f0..0x55daa1f` and `0x55daa20..0x55dad4f`).
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::hint::black_box;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct User(pub [u8; 20]);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Time12(pub u32, pub u32, pub u32);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Class {
    C0,
    C1,
    C2,
    C3,
    C4,
}

#[repr(C)]
pub struct UserState {
    pub pad: [u8; 0x3c],
    pub tier: Class,
    pub tail: [u8; 3],
}

pub static DEFAULT_USER_STATE: LazyLock<UserState> = LazyLock::new(|| {
    black_box(UserState {
        pad: [0; 0x3c],
        tier: Class::C0,
        tail: [0; 3],
    })
});

#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    S1(String) = 2,
    B1(Box<dyn core::any::Any>) = 0x3d,
    E108 = 0x108,
    E180 = 0x180,
    E191(&'static str) = 0x191,
    E193(u8) = 0x193,
    Last = 0x1a1,
}

#[derive(Default)]
pub struct UserStates(pub u64);

#[derive(Default)]
pub struct OutcomeTracker(pub [u64; 4]);

#[derive(Default)]
pub struct DexMeta(pub [u64; 4]);

#[derive(Default)]
pub struct Venues(pub [u64; 4]);

#[inline(never)]
pub fn is_dup_venue(name: &str, venues: &Venues, meta: &DexMeta) -> bool {
    black_box((name, venues, meta));
    black_box(false)
}
