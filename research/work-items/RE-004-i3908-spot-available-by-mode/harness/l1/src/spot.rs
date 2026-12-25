//! A user's available spot balance by mode, node #115 0x57cbe30 and its copy 0x269b140. Names inferred.
use crate::qtys::Wei;
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

/// Sorted ring for few entries, B-tree for many.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Balance {
    pub total: u64,
    pub hold: u64,
    pub entry_ntl: u64,
}

#[repr(C)]
pub struct UserSpot {
    pub balances: L1Map<u64, Balance>,
    pub rest: [u64; 6],
}

impl Default for UserSpot {
    #[inline(never)]
    fn default() -> Self {
        black_box(Self { balances: L1Map::Large(BTreeMap::new()), rest: [0; 6] })
    }
}

static EMPTY_USER: LazyLock<UserSpot> = LazyLock::new(UserSpot::default);

/// Stand-in for the ring search 0x45584b0.
#[inline(never)]
fn ring_search(ring: &VecDeque<(u64, Balance)>, token: &u64) -> Result<usize, usize> {
    ring.binary_search_by(|(key, _)| key.cmp(token))
}

impl UserSpot {
    #[inline]
    pub(crate) fn balance(&self, token: &u64) -> Balance {
        let token = *token;
        match &self.balances {
            L1Map::Small(ring) => ring_search(ring, &token).ok().and_then(|i| ring.get(i)).map(|(_, v)| *v),
            L1Map::Large(tree) => tree.get(&token).copied(),
        }
        .unwrap_or_default()
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 0x370],
    pub user_states: IndexMap<Address, UserSpot>,
}

impl SpotClearinghouse {
    #[inline]
    pub(crate) fn user(&self, user: Address) -> &UserSpot {
        self.user_states.get(&user).unwrap_or(&EMPTY_USER)
    }
    #[inline]
    pub(crate) fn balance(&self, user: &Address, token: &u64) -> Balance {
        self.user(*user).balance(token)
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode {
    None,
    First,
    Second,
    Last,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Amount {
    None,
    First(Wei),
    Second(Wei),
    Last,
}

#[repr(C)]
pub struct Context<'a> {
    pub spot: &'a SpotClearinghouse,
    pub user: &'a Address,
    pub token: &'a u64,
}

#[inline(never)]
pub fn available_by_mode(mode: Mode, ctx: &Context) -> Amount {
    match mode {
        Mode::None => Amount::None,
        Mode::First => {
            let b = ctx.spot.balance(ctx.user, ctx.token);
            Amount::First(Wei(b.total) - Wei(b.hold))
        }
        Mode::Second => {
            let b = ctx.spot.balance(ctx.user, ctx.token);
            Amount::Second(Wei(b.total) - Wei(b.hold))
        }
        Mode::Last => Amount::Last,
    }
}

/// Other users of the lookups, which keep them out of line as in the node.
#[inline(never)]
pub fn other_users(spot: &SpotClearinghouse, user: &Address, token: &u64) {
    black_box(spot.user_states.get(black_box(user)).is_some());
    black_box(spot.user_states.get(black_box(user)).map(|u| u.rest[0]));
    black_box(EMPTY_USER.balance(token).hold);
}
