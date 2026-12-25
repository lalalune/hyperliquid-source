//! Spot state read by the coin supply, node #115 0x3c47b60. Names inferred.
use indexmap::IndexMap;
use std::collections::{BTreeMap, VecDeque};
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
        black_box(Self {
            balances: L1Map::Large(BTreeMap::new()),
            rest: [0; 6],
        })
    }
}

static EMPTY_USER: LazyLock<UserSpot> = LazyLock::new(UserSpot::default);

impl UserSpot {
    #[inline]
    pub(crate) fn balance(&self, token: &u64) -> Balance {
        let token = *token;
        match &self.balances {
            L1Map::Small(ring) => ring
                .binary_search_by(|(k, _)| k.cmp(&token))
                .ok()
                .and_then(|i| ring.get(i))
                .map(|(_, v)| *v),
            L1Map::Large(tree) => tree.get(&token).copied(),
        }
        .unwrap_or_default()
    }
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub native: Option<u64>,
    pub head: [u64; 9],
    pub systems: IndexMap<u64, u64>,
    pub gap: [u64; 90],
    pub user_states: IndexMap<Address, UserSpot>,
    pub gap2: [u64; 43],
    pub max_supply: L1Map<u64, u64>,
    pub future: L1Map<u64, u64>,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(SpotClearinghouse, systems) == 0x58 && offset_of!(SpotClearinghouse, user_states) == 0x370);
    assert!(offset_of!(SpotClearinghouse, max_supply) == 0x510);
};
impl L1Map<u64, u64> {
    #[inline]
    pub fn get(&self, key: &u64) -> Option<&u64> {
        match self {
            L1Map::Small(ring) => ring.binary_search_by(|(k, _)| k.cmp(key)).ok().and_then(|i| ring.get(i)).map(|(_, v)| v),
            L1Map::Large(tree) => tree.get(key),
        }
    }
}

impl SpotClearinghouse {
    /// The key is taken by value, so its temporary ends before the address is built.
    #[inline]
    pub fn system(&self, token: u64) -> Option<&u64> {
        self.systems.get(&token)
    }
    #[inline]
    pub fn system_address(&self, token: u64) -> Option<Address> {
        self.system(token).map(|_| Address::system(token))
    }
    #[inline]
    pub(crate) fn user(&self, user: Address) -> &UserSpot {
        self.user_states.get(&user).unwrap_or(&EMPTY_USER)
    }
    #[inline]
    pub(crate) fn balance(&self, user: &Address, token: &u64) -> Balance {
        self.user(*user).balance(token)
    }
}

/// Other users of the lookups, which keep them out of line as in the node.
#[inline(never)]
pub fn other_users(spot: &SpotClearinghouse, user: &Address, token: &u64) {
    black_box(spot.user_states.get(black_box(user)).is_some());
    black_box(spot.user_states.get(black_box(user)).map(|u| u.rest[0]));
    black_box(EMPTY_USER.balance(token).hold);
}
pub fn put(m: &mut IndexMap<u64, u64>, k: u64) {
    m.insert(k, 1);
}
pub fn walk(set: &std::collections::BTreeSet<Address>, f: fn(&Address)) {
    for a in set {
        f(a)
    }
}
pub fn grow(v: &mut Vec<(Address, u64)>, a: Address) {
    v.push((a, 1))
}
