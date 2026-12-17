//! Callees outside this comparison. They only keep the call boundary.
use crate::types::*;
use std::collections::BTreeMap;
use std::hint::black_box as b;

#[inline(never)]
pub fn display_inner<const T: bool>(s: &mut State, u: &User, name: String) -> Check {
    b((T, s, u, name));
    b(Ok(()))
}
#[inline(never)]
pub fn sub_spot_inner(s: &mut State, u: &User, v: &SubSpotTransfer) -> Check {
    b((s, u, v));
    b(Ok(()))
}
#[inline(never)]
pub fn account(s: &State, mut u: User) -> &Account {
    b((s, &mut u));
    b(unsafe { &*(s as *const State).cast() })
}
#[inline(never)]
pub fn insert<const T: bool>(map: &mut BTreeMap<User, Entry>, u: User, entry: Entry) -> Option<Entry> {
    b((T, map, &u, &entry));
    b(Some(entry))
}
unsafe extern "Rust" {
    pub fn sign_inner(sets: &mut [u64; 0x43], mode: u8, u: &User, v: SignValidators, bridge: &mut u64) -> Check;
    pub fn find_dex(universe: &[u64; 2], name: *const u8, len: usize) -> Result<&'static [usize; 16], Error>;
}
