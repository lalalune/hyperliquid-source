//! Spot clearinghouse.
use crate::l1_map::L1Map;
use crate::qtys::{Usd, Wei};
use crate::Address;
use std::hint::black_box;
use std::sync::LazyLock;

#[derive(Clone, Copy, Default)]
pub struct Balance {
    pub total: Wei,
    pub hold: Wei,
    pub entry: u64,
}

pub struct Balances {
    pub rows: L1Map<usize, Balance>,
    pub rest: [u64; 6],
}

/// The rows of a user without an entry. The initializer of the node is not reconstructed.
static NO_BALANCES: LazyLock<Balances> =
    LazyLock::new(|| Balances { rows: L1Map::Large(Default::default()), rest: black_box([0; 6]) });

/// Stands for the IndexMap of the node; `get` is 0x4716cc0.
pub struct Users(pub [u64; 9]);

impl Users {
    #[inline(never)]
    fn get(&self, user: &Address) -> Option<&Balances> {
        black_box((self, user));
        black_box(None)
    }
}

#[repr(C)]
pub struct Spot {
    pub head: [u64; 110],
    pub users: Users,
}

impl Spot {
    /// Stands for 0x3bf4fa0.
    #[inline(never)]
    pub fn covers(&self, user: &Address, token: usize, wei: Wei) -> bool {
        black_box((self, user, token, wei));
        black_box(true)
    }

    /// The rows of `user`, or the shared empty rows.
    pub fn user(&self, user: &Address) -> &Balances {
        self.users.get(user).unwrap_or(&NO_BALANCES)
    }
}
