use crate::account::Account;
use crate::map::AssetMap;
use std::collections::VecDeque;
use std::hint::black_box;
use std::sync::LazyLock;

pub type User = [u8; 20];

pub static NO_ACCOUNT: LazyLock<Account> = LazyLock::new(|| Account {
    positions: AssetMap::Flat(VecDeque::new()),
    rest: black_box([0; 11]),
});

#[repr(C)]
pub struct Users {
    pub rows: Vec<Account>,
    pub rest: [u64; 6],
}

impl Users {
    /// Stands in for 0x4716be0.
    #[inline(never)]
    pub fn get(&self, user: &User) -> Option<&Account> {
        black_box(user);
        self.rows.get(black_box(0))
    }
}
