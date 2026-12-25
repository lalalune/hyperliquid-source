//! Offline roots for two classification calls from 0x2c206b0.
//! Only the record stride and key offset of the second index are observed.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;
type ByToken = IndexMap<usize, usize>;
type ByIndex = IndexMap<usize, [u128; 9]>;
#[repr(C)]
pub struct Classes {
    pub by_token: ByToken,
    pub skip: [u8; 0x90 - std::mem::size_of::<ByToken>()],
    pub by_index: ByIndex,
    pub skip2: [u8; 0x1b8 - 0x90 - std::mem::size_of::<ByIndex>()],
    pub fixed: BTreeSet<usize>,
}
#[repr(C)]
pub struct Spot {
    pub pairs: Vec<[usize; 4]>,
    pub pad: [u8; 0x48 - 24],
    pub classes: Classes,
}

mod classes;
use classes::*;
impl Classes {
    #[inline]
    fn resolve(&self, token: usize) -> TokenClass {
        token_class(
            token,
            &self.fixed,
            |key| self.by_token.get(key).copied(),
            |index| self.by_index.get(index).is_some(),
        )
    }
}
#[inline(never)]
pub fn class_token(c: &Classes, i: usize) -> TokenClass {
    c.resolve(i)
}
#[inline(never)]
pub fn class_pair(s: &Spot, i: usize) -> TokenClass {
    s.classes.resolve(spot_meta::base_token(&s.pairs, i))
}
mod other;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
fn main() {
    other::usage(&mut Default::default(), &mut Default::default());
    black_box(class_token as *const ());
    black_box(class_pair as *const ());
}
