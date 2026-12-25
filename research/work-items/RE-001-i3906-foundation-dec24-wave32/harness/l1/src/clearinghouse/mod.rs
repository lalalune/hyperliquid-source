//! One exchange: its accounts, positions and oracle prices.
pub mod account;
pub mod oracle {
    pub mod oracle;
}
use crate::{l1_map::L1Map, terms::Side};
pub use account::Account;
use indexmap::IndexMap;
use std::{hash::{Hash, Hasher}, mem::offset_of, sync::LazyLock};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
impl Hash for User {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[repr(C)]
pub struct Position {
    pub x: [u64; 2],
    pub szi: i64,
    pub y: [u64; 5],
}
#[repr(C)]
pub struct Clearinghouse {
    pub meta: [u64; 12],
    pub users: IndexMap<User, Account>,
    pub y: [u64; 20],
    pub oracle: oracle::oracle::Oracle,
    pub z: [u64; 118],
}
const _: () = assert!(
    offset_of!(Clearinghouse, users) == 0x60
        && offset_of!(Clearinghouse, oracle) == 0x148
        && size_of::<Clearinghouse>() == 0x510
        && size_of::<Account>() == 0x78
);

/// The account of a user without one (node: `0x64fda80`).
pub(crate) static EMPTY: LazyLock<Account> = LazyLock::new(Account::default);

impl Clearinghouse {
    pub fn account(&self, user: &User) -> &Account {
        self.users.get(user).unwrap_or(&EMPTY)
    }

    /// Size of a reduce-only order: at most the position, and none if it would not reduce it.
    #[inline]
    pub fn reducible(&self, user: User, asset: u64, sz: Option<u64>, side: Side) -> Option<u64> {
        let szi = self.account(&user).position(asset)?.szi;
        if szi == 0 || (szi > 0) != (side == Side::A) {
            return None;
        }
        let n = szi.unsigned_abs();
        Some(match sz {
            Some(sz) => n.min(sz),
            None => n,
        })
    }
}
