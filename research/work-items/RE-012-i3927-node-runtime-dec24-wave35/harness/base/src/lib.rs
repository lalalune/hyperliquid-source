//! Boundary: the critical message writer, the length-limited text and the staking lookup. Nothing is sent.
pub mod l1_map;
pub mod lock;
use std::{fmt, hint::black_box, panic::Location};
pub type Address = [u8; 20];

/// Options of a critical message; all are at their defaults here.
#[derive(Default)]
#[repr(C)]
pub struct Options { pub channel: Option<&'static str>, pub a: bool, pub b: bool, pub c: bool, pub d: bool, pub e: bool, pub f: bool }
#[inline(never)]
pub fn critical(options: Options, text: fmt::Arguments<'_>, site: &'static Location<'static>) {
    black_box((options, text, site));
    if black_box(false) { panic!() }
}

/// Settings and accounts of the staking part of the state.
pub struct Staking { pub head: [u64; 6], pub users: std::collections::BTreeSet<Address> }
/// Error of the lookup: a layout stand-in whose drop code is a call.
pub struct Fault(pub u16, pub [u64; 13]);
impl Drop for Fault { #[inline(never)] fn drop(&mut self) { black_box(self); if black_box(false) { panic!() } } }
impl Staking {
    pub fn users(&self) -> impl Iterator<Item = &Address> { self.users.iter() }
    #[inline]
    pub fn users_inline(&self) -> std::collections::btree_set::Iter<'_, Address> { self.users.iter() }
    #[inline(never)]
    pub fn signer_of(&self, user: Address) -> Result<Address, Fault> {
        black_box((self, user));
        if black_box(false) { panic!() }
        black_box(None).unwrap()
    }
}
