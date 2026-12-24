//! Types and callees that live outside the handler's crate in #115 (reached through the GOT or inlined).
#![allow(dead_code)]
mod err;
mod l1_map;
mod users;
pub use err::L1Err;
pub use l1_map::L1Map;
use std::hint::black_box;
pub use users::Users;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct User(pub [u8; 20]);

#[derive(Clone)]
/// One-field wrapper, see RE-001-i3925-vaults-create-address-entry.
pub struct Text(pub String);

#[derive(Clone)]
pub struct CreateVault {
    pub name: String,
    pub description: Text,
    pub initial_usd: u64,
    pub nonce: u64,
    pub max_usdc_fee: Option<u64>,
}

pub use l1_map::check_len;
/// Below u64::MAX / 20; the error carries the amount.
pub fn check_amount(x: u64) -> Result<u64, L1Err> {
    in_bound(x, u64::MAX / 20, || L1Err::AmountTooLarge(x))
}

/// Stand-in for 0x46dba10 (reconstructed in RE-001-i3925-vaults-create-address-entry).
#[inline(never)]
pub fn vault_address(creator: &User, req: &CreateVault) -> Result<User, L1Err> {
    if black_box(false) {
        panic!()
    }
    black_box(req);
    black_box(Ok(*creator))
}

pub struct Spot(pub u64);
impl Spot {
    /// Stand-in for 0x3bfcf60.
    #[inline(never)]
    pub fn has_user_state(&self, user: User) -> bool {
        if black_box(false) {
            panic!()
        }
        black_box(user);
        black_box(self.0) == 1
    }
}
impl std::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("e")
    }
}

pub fn in_bound<E, F: FnOnce() -> E>(x: u64, max: u64, err: F) -> Result<u64, E> {
    if x < max {
        Ok(x)
    } else {
        Err(err())
    }
}
