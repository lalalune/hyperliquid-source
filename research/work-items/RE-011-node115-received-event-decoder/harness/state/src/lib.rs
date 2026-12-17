//! Stand-ins for node crates that the callbacks reach through imported slots.
//! Only their signatures and layouts are modelled; their bodies are not recovered.
#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::collections::hash_map::RandomState;
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::sync::LazyLock;

/// Twenty raw bytes. `Hash` writes them without a length prefix.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserAddress(pub [u8; 20]);

impl Hash for UserAddress {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

pub struct UserRow {
    pub unread: [u64; 8],
}
pub type Users = IndexMap<UserAddress, UserRow, RandomState>;

pub struct Delegations {
    pub unread: [u64; 4],
}

#[repr(C)]
pub struct DelegatorSummary {
    pub words: [u64; 4],
}

#[inline(never)]
pub fn delegator_summary(state: &Delegations, user: &UserAddress) -> DelegatorSummary {
    black_box((state.unread.as_ptr(), user.0.as_ptr()));
    black_box(DelegatorSummary {
        words: [1, 2, 3, 4],
    })
}

pub struct Dex {
    pub unread: [u64; 162],
}

#[inline(never)]
pub fn withdrawable(dex: &Dex, user: &UserAddress) -> u64 {
    black_box((dex.unread.as_ptr(), user.0.as_ptr()));
    black_box(1)
}

static SUMMARY: LazyLock<(u64, u64)> = LazyLock::new(|| {
    let count = std::env::args().count() as u64;
    (count, count + 1)
});

/// Stand-in for the cached argument summary at `0x1560a40`.
#[inline(never)]
pub fn argument_summary() -> (u64, u64) {
    *SUMMARY
}
