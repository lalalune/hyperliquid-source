//! Stand-in lending store layouts for the 0x0811 user lending position callback.
//! Only the observed offsets, element sizes, and ring/tree search shapes are modelled.
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::sync::LazyLock;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserAddress(pub [u8; 20]);

/// Stand-in for the 0xb0-byte reserve entry; `0x0811` only checks key membership.
#[repr(C)]
pub struct Reserve {
    pub raw: [u64; 22],
}
const _: () = assert!(size_of::<Reserve>() == 0xb0);

/// Sorted map: a ring while small, a B-tree when large.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
const _: () =
    assert!(size_of::<L1Map<u64, Reserve>>() == 0x20 && size_of::<(u64, Reserve)>() == 0xb8);

impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            Self::Ring(ring) => search(ring, key).is_ok(),
            Self::Tree(tree) => tree.contains_key(key),
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Ring(ring) => search(ring, key)
                .ok()
                .and_then(|i| ring.get(i).map(|(_, v)| v)),
            Self::Tree(tree) => tree.get(key),
        }
    }
}

#[inline]
fn search<K: Ord, V>(ring: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    ring.binary_search_by(|(k, _)| k.cmp(key))
}

#[repr(C)]
pub struct BoleState {
    pub unread_00: [u64; 11],
    pub reserves: L1Map<u64, Reserve>,
    pub fee_rate: u64,
}
const _: () = assert!(
    std::mem::offset_of!(BoleState, reserves) == 0x58
        && std::mem::offset_of!(BoleState, fee_rate) == 0x78
);

/// Two 16-byte halves (supplied / borrowed raw state) copied field-by-field.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserTokenState {
    pub supplied: [u64; 2],
    pub borrowed: [u64; 2],
}

#[repr(C)]
pub struct User {
    pub positions: L1Map<u64, UserTokenState>,
    pub unread: [u64; 3],
}

#[repr(C)]
pub struct Lending {
    pub prefix: BoleState,
    pub unread_80: u64,
    pub users: BTreeMap<[u8; 20], User>,
}

const _: () = {
    assert!(size_of::<(u64, UserTokenState)>() == 40);
    assert!(size_of::<User>() == 56);
    assert!(std::mem::offset_of!(Lending, users) == 0x88);
};

static EMPTY: LazyLock<User> = LazyLock::new(|| User {
    positions: L1Map::Ring(VecDeque::new()),
    unread: [0; 3],
});

impl Lending {
    /// Stand-in for `0x369a210`, reached through GOT slot `0x64e6498`.
    #[inline(never)]
    pub fn user(&self, key: UserAddress) -> &User {
        self.users.get(&key.0).unwrap_or(&EMPTY)
    }
}
