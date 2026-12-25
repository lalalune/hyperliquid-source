//! Per-user positions of one market state, as far as the order sorts read them. Names are inferred.
mod account;
mod map;

pub use account::{Account, Position};
use indexmap::IndexMap;
pub use map::SmallMap;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::sync::LazyLock;

/// Bytes that hash without a length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bytes<const N: usize>(pub [u8; N]);

pub type Address = Bytes<20>;

impl<const N: usize> Hash for Bytes<N> {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

static NO_ACCOUNT: LazyLock<Account> =
    LazyLock::new(|| Account { positions: SmallMap::Flat(VecDeque::new()), rest: black_box([0; 11]) });

#[repr(C)]
pub struct State {
    pub head: [u64; 12],
    pub users: IndexMap<Address, Account>,
}

impl State {
    /// The signed size of a position, zero without one.
    pub fn size(&self, user: Address, asset: u64) -> i64 {
        let account = self.users.get(&user).unwrap_or(&NO_ACCOUNT);
        account.position(asset).map_or(0, |p| p.size)
    }

    pub fn word(&self, user: Address, asset: u64) -> Option<u64> {
        let account = self.users.get(&user).unwrap_or(&NO_ACCOUNT);
        account.position(asset).map(|p| p.more[3])
    }

    pub fn holds(&self, user: Address, asset: u64) -> bool {
        self.users.get(&user).is_some_and(|a| a.position(asset).is_some())
    }

    pub fn clear(&mut self, user: Address) {
        if let Some(account) = self.users.get_mut(&user) {
            account.rest = [0; 11];
        }
    }

    pub fn put(&mut self, user: Address, account: Account) -> Option<Account> {
        self.users.insert(user, account)
    }

    pub fn has(&self, user: Address) -> bool {
        self.users.contains_key(&user)
    }

    pub fn entry(&mut self, user: Address, fresh: fn() -> Account) -> &mut Account {
        self.users.entry(user).or_insert_with(fresh)
    }

    pub fn remove(&mut self, user: Address) -> Option<Account> {
        self.users.swap_remove(&user)
    }

    pub fn shift(&mut self, user: Address) -> Option<Account> {
        self.users.shift_remove(&user)
    }
}

/// A second key type, so that the hasher is shared.
pub fn lookup(words: &IndexMap<Bytes<16>, u64>, key: &Bytes<16>) -> Option<u64> {
    words.get(key).copied()
}
