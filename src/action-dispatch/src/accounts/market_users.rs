//! User lookup shared by the two #115 market cancellation paths.
//! Values are opaque here. No target pointers are dereferenced.
use std::collections::{BTreeMap, VecDeque};

#[repr(C, align(8))]
pub struct MarketValue(pub [u8; 0x58]);

#[repr(C)]
pub struct UserRow {
    pub user: [u8; 20],
    pub value: MarketValue,
}

/// Deque keys must be strictly increasing in logical order.
#[derive(Clone, Copy)]
pub enum MarketUsers<'a> {
    Deque(&'a VecDeque<UserRow>),
    Tree(&'a BTreeMap<[u8; 20], MarketValue>),
}

// Preserve the separate search boundary at 0x24c6ea0.
#[inline(never)]
fn search(rows: &VecDeque<UserRow>, user: &[u8; 20]) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.user.cmp(user))
}

impl<'a> MarketUsers<'a> {
    /// A miss skips collection and cancellation for this market.
    pub fn lookup(self, user: &[u8; 20]) -> Option<&'a MarketValue> {
        match self {
            Self::Tree(rows) => rows.get(user),
            Self::Deque(rows) => rows.get(search(rows, user).ok()?).map(|row| &row.value),
        }
    }
}
