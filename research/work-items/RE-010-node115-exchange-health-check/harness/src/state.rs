//! Layouts of the exchange state with the fields that the check reads. `C` only tells equal layouts apart.
use base_l1::*;
use std::collections::BTreeSet;
/// Error code; `Ok(())` of `Result<(), E>` is 0x11.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum E { E0, E1, E2, E3, E4, E5, E6, E7, E8, E9, E10, E11, E12, E13, E14, E15, E16 }
#[repr(C)]
pub struct Base { pub p0: [u8; 0x90], pub meta: [u64; 4], pub p1: [u8; 0x670 - 0xb0], pub users: Users, pub p2: [u8; 0x6c8 - 0x688], pub reserves: [u64; 4] }
#[repr(C)]
pub struct State<const N: usize, const C: usize> { pub base: Base, pub pad: [u8; N], pub negative: BTreeSet<User> }
pub type Main = State<{ 0xb78 - 0x6e8 }, 0>;
pub type Second = State<{ 0xb78 - 0x6e8 }, 1>;
pub type Third = State<{ 0x16e8 - 0x6e8 }, 2>;
