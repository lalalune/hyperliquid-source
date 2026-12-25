//! The user whose state is read, and a lookup by it. A module of its own is a codegen unit of its own: the readers then
//! reach the two statics by address and do not see their contents.
use sampler::{
    ActionError,
    user::{Address, Dex, Ledger, zero},
};
use std::{hint::black_box, sync::LazyLock};

pub static SYSTEM: Address = Address([
    0x4f, 0xae, 0xc9, 0x3f, 0xf9, 0x8a, 0xb5, 0x8b, 0xac, 0xb9, 0x3d, 0xda, 0x55, 0x0b, 0xcb, 0x82, 0x94, 0xe5, 0x90, 0xee,
]);
pub static DEFAULT_USER: LazyLock<Address> = LazyLock::new(|| black_box(Address([1; 20])));

/// Zero and one fixed address stand for the default user. No inline hint: the readers get the body at link time.
pub fn effective(user: &Address) -> Address {
    if *user == zero() || *user == SYSTEM { *DEFAULT_USER } else { *user }
}
/// Row of a perp DEX. No inline hint, as above.
pub fn dex_of(ledger: &Ledger, index: u64) -> &Dex {
    ledger.dexes.0.get(index as usize).ok_or(ActionError::NoAnnotationStore).unwrap()
}
#[inline(never)]
pub fn tier(ledger: &Ledger, user: Address, dex: u64, flag: bool) -> u64 {
    black_box((ledger, &user, dex, flag));
    black_box(0)
}
