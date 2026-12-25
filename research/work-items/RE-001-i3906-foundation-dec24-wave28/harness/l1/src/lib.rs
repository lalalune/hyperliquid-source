//! 0x23fcd50: places a trigger order. MIT.
#![allow(dead_code)]
mod place;
mod callee;
mod dex_registry;
mod rmap;

#[inline(never)]
pub fn keep() -> usize { place::place as usize ^ callee::others as usize }
