//! Spot account store stand-ins. Offsets and strides are observed; names are descriptive.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Twenty raw bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserAddress(pub [u8; 20]);
impl AsRef<[u8]> for UserAddress {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Balance {
    pub total: u64,
    pub hold: u64,
    pub entry_notional: u64,
}
#[repr(C)]
pub struct Entry {
    pub key: u64,
    pub value: Balance,
}
pub enum Store {
    Ring(VecDeque<Entry>),
    Tree(BTreeMap<u64, Balance>),
}

/// 80 bytes, the distance from the default row to its `Once`.
#[repr(C)]
pub struct Account {
    pub balances: Store,
    pub unread: [u64; 6],
}
const _: () = assert!(size_of::<Account>() == 80);
impl Account {
    pub fn new(seed: u64) -> Self {
        let balances = if seed > 3 { Store::Tree(BTreeMap::new()) } else { Store::Ring(VecDeque::new()) };
        Self { balances, unread: [seed; 6] }
    }
}
pub struct Accounts(pub [u64; 11]);
impl Accounts {
    /// Stand-in for `0x4716cc0`.
    #[inline(never)]
    pub fn get<Q: AsRef<[u8]>>(&self, user: &Q) -> Option<&Account> {
        black_box((self.0.as_ptr(), user.as_ref().as_ptr()));
        black_box(None)
    }
}
