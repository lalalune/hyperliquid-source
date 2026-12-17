//! RE-010 #3924. Native layout projection for the production freeze loop.
//! Emit objects only. The pair lookup has a separate Rust ABI boundary.
use std::collections::BTreeSet;
type Address = [u8; 20];
#[repr(C)]
pub struct Exchange {
    prefix: std::cell::Cell<[u8; 0x90]>,
    spot: Spot,
}
unsafe extern "Rust" {
    safe fn pair(spot: &Spot, user: Address, index: usize) -> bool;
}
pub mod keys;
use keys::{AdmissionKey, Market};
type Selection = BTreeSet<AdmissionKey>;
mod freeze;
#[repr(C)]
pub struct Spot {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
#[repr(C)]
pub struct Token {
    before: [u8; 16],
    mode: u32,
    other: u32,
    frozen: BTreeSet<Address>,
    tail: [u8; 0x158 - 0x30],
}

impl freeze::FreezeLookup for Spot {
    fn token(&self, user: &Address, index: usize) -> bool {
        let t = self.tokens.get(index).unwrap();
        t.mode == 1 && t.frozen.contains(user)
    }
    fn pair(&self, user: Address, index: usize) -> bool {
        pair(self, user, index)
    }
}
#[repr(u16)]
pub enum Error {
    First = 0,
    Frozen = 0x16e,
    Other([u128; 6]) = 417,
}
mod admission {
    use super::*;
    #[inline(never)]
    pub fn check_frozen(ctx: &Exchange, user: &Address, keys: &Selection) -> Result<(), Error> {
        freeze::check(&ctx.spot, user, keys, Error::Frozen)
    }
    #[inline(never)]
    pub fn wrapper(ctx: &Exchange, user: &Address, keys: &Selection) -> bool {
        check_frozen(ctx, user, keys).is_ok()
    }
}
fn main() {
    std::hint::black_box(admission::wrapper as *const ());
}
const _: () = {
    assert!(std::mem::size_of::<AdmissionKey>() == 16);
    assert!(std::mem::offset_of!(Exchange, spot) == 0x90);
    assert!(std::mem::offset_of!(Spot, tokens) == 24);
    assert!(std::mem::size_of::<Token>() == 0x158);
    assert!(std::mem::offset_of!(Token, mode) == 0x10);
    assert!(std::mem::offset_of!(Token, frozen) == 0x18);
    assert!(std::mem::size_of::<Result<(), Error>>() == 112);
};
