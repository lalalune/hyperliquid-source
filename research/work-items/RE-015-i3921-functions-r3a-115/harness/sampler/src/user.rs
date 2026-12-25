//! Ledger fields read by the role and the coin answer. Offsets are those of the node.
use crate::{ActionError, L1Map};
use indexmap::IndexMap;
use std::{hint::black_box, mem::offset_of, sync::LazyLock};

/// 20-byte address. Its hash writes the bytes without a length, as the node's hash function 0x4717440 does.
#[derive(Clone, Copy, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);
impl PartialEq for Address {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice() == other.0.as_slice()
    }
}
impl std::hash::Hash for Address {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

/// One perp DEX, 0x510 bytes.
pub struct Dex(pub [u64; 0xa2]);
#[repr(C)]
pub struct Dexes(pub Vec<Dex>);

#[repr(C)]
pub struct Ledger {
    pub a: [u64; 0x1330 / 8],
    pub dexes: Dexes,
    pub b: [u64; (0x14d8 - 0x1348) / 8],
    pub users: IndexMap<Address, [u64; 8]>,
    pub c: [u64; (0x1588 - 0x1520) / 8],
    pub vaults: L1Map<Address, [u64; 23]>,
    pub d: [u64; (0x46f0 - 0x15a8) / 8],
    pub agent_to_user: IndexMap<Address, Address>,
    pub e: [u64; (0x4810 - 0x4738) / 8],
    pub sub_account_to_master: IndexMap<Address, Address>,
}
const _: () = {
    assert!(offset_of!(Ledger, dexes) == 0x1330 && offset_of!(Ledger, users) == 0x14d8);
    assert!(offset_of!(Ledger, vaults) == 0x1588 && offset_of!(Ledger, agent_to_user) == 0x46f0);
    assert!(offset_of!(Ledger, sub_account_to_master) == 0x4810 && size_of::<Dex>() == 0x510);
};

/// Stands for `IndexMap::get` of this map, which the node keeps out of line.
#[inline(never)]
pub fn owner_of_agent<'a, V>(map: &'a IndexMap<Address, V>, agent: &Address) -> Option<&'a V> {
    black_box((map, agent));
    black_box(None)
}
#[inline(never)]
pub fn get_by_name<'a>(dexes: &'a Dexes, name: &str) -> Result<&'a Dex, ActionError> {
    black_box((dexes, name));
    black_box(None).unwrap()
}
#[inline(never)]
pub fn parse_perp(coin: &str, dex: &Dex) -> Result<u64, ActionError> {
    black_box((coin, dex));
    black_box(None).unwrap()
}
#[inline(never)]
pub fn tier(ledger: &Ledger, user: &Address, dex: u64, flag: bool) -> u64 {
    black_box((ledger, user, dex, flag));
    black_box(0)
}
#[inline(never)]
pub fn describe(dex: &Dex, asset: u64, user: &Address, one: u32, tier: u64) -> String {
    black_box((dex, asset, user, one, tier));
    black_box(None).unwrap()
}

pub static SYSTEM: Address = Address([
    0x4f, 0xae, 0xc9, 0x3f, 0xf9, 0x8a, 0xb5, 0x8b, 0xac, 0xb9, 0x3d, 0xda, 0x55, 0x0b, 0xcb, 0x82, 0x94, 0xe5, 0x90, 0xee,
]);
pub static DEFAULT_USER: LazyLock<Address> = LazyLock::new(|| black_box(Address([1; 20])));

/// The user whose state is read: the zero and one fixed address stand for the default user.
#[inline]
pub fn default_user() -> Address {
    *DEFAULT_USER
}
#[inline]
pub fn effective(user: &Address) -> Address {
    let zero = zero();
    if *user == zero || *user == SYSTEM { default_user() } else { *user }
}

/// Further users of the maps, so that their hash and lookup stay out of line.
#[inline(never)]
pub fn more(l: &mut Ledger, k: &Address) -> usize {
    l.users.insert(*k, black_box([0; 8]));
    l.sub_account_to_master.insert(*k, black_box(Address([0; 20])));
    l.users.get_index_of(k).unwrap_or(1) + l.sub_account_to_master.get_index_of(k).unwrap_or(2)
}

#[inline]
pub fn zero() -> Address {
    Address([0; 20])
}

impl Ledger {
    #[inline]
    pub fn owner(&self, user: Address) -> Option<Address> {
        owner_of_agent(&self.agent_to_user, &user).copied()
    }
    #[inline]
    pub fn is_vault(&self, user: Address) -> bool {
        self.vaults.contains_key(&user)
    }
    #[inline]
    pub fn master(&self, user: Address) -> Option<Address> {
        self.sub_account_to_master.get(&user).copied()
    }
}
