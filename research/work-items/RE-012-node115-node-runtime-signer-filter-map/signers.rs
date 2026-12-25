// Clean-room stand-in for the validator -> signer filter_map closure at node #115 0x5a321c0.
// signer_of is the staking lookup (0x3c3f5a0, packet RE-008-i3928-staking-profile-signer-115),
// called through its GOT slot as an extern crate function. Error is a layout stand-in: a u16
// tag whose first free value 0x1a2 is the Ok niche (the target tests word [rsp+0x30] == 0x1a2),
// 112 bytes, with drop glue large enough to stay out of line like the shared error drop.
use std::collections::{BTreeMap, BTreeSet};
type Address = [u8; 20];
pub struct State {
    _opaque: [u8; 8],
}
#[repr(u16)]
pub enum Error {
    Wide([u128; 6]),
    S(String),
    V(Vec<u64>),
    B(Box<Error>),
    T(String, String, Vec<String>),
    O(Option<Box<[u8]>>, String),
    M(BTreeMap<u64, String>),
    NoProfile = 0x95,
    Last = 0x1a1,
}
unsafe extern "Rust" {
    safe fn signer_of(state: &State, key: Address) -> Result<Address, Error>;
}
#[unsafe(no_mangle)]
pub fn signers(state: &State, users: &BTreeSet<Address>) -> Vec<(Address, Address)> {
    users.iter().filter_map(|u| signer_of(state, *u).ok().map(|s| (*u, s))).collect()
}
