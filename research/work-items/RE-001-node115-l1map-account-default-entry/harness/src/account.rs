//! Account value with its layout, the lazy default and the user table. Field names are inferred.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::sync::LazyLock;

pub type Address = [u8; 20];

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Clone + Ord, V: Clone> Clone for Map<K, V> {
    #[inline(never)]
    fn clone(&self) -> Self {
        match self {
            Self::Small(rows) => Self::Small(rows.clone()),
            Self::Large(tree) => Self::Large(tree.clone()),
        }
    }
}

/// 120 bytes. The clone is a separate function, as at 0x3f47190.
pub struct Account {
    pub positions: Map<u64, [u64; 8]>,
    pub total: u64,
    pub days: Map<u64, [u64; 2]>,
    pub balance: i64,
    pub words: [u64; 3],
    pub time: (i32, u32, u32),
}
impl Clone for Account {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self {
            positions: self.positions.clone(),
            total: self.total,
            days: self.days.clone(),
            balance: self.balance,
            words: self.words,
            time: self.time,
        }
    }
}
impl Default for Account {
    #[inline(never)]
    fn default() -> Self {
        Self {
            positions: Map::Small(VecDeque::new()),
            total: 0,
            days: Map::Small(VecDeque::new()),
            balance: 0,
            words: [0; 3],
            time: (0xf6401a, 0, 0),
        }
    }
}

static EMPTY: LazyLock<Account> = LazyLock::new(Account::default);

/// Stand-in for the IndexMap at context +0x60. Its lookup (0x4716be0) is not reconstructed here.
pub struct Users(pub Vec<(Address, Account)>);
impl Users {
    #[inline(never)]
    pub fn get(&self, user: &Address) -> Option<&Account> {
        black_box(&self.0).iter().find(|row| row.0 == *black_box(user)).map(|row| &row.1)
    }
}

#[repr(C)]
pub struct Context {
    pub head: [u64; 12],
    pub users: Users,
}
impl Context {
    /// A copy of the user's account, or of the empty one.
    pub fn account(&self, user: &Address) -> Account {
        let user = *user;
        self.users.get(&user).unwrap_or(&EMPTY).clone()
    }
}
