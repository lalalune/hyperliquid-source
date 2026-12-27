// SPDX-License-Identifier: MIT
//! RE-010 #3924, Linux x86-64 node #115, liquidation admission.
//! Layout projections use the MIT dispatch-admission/native.rs and
//! override-lookups/main.rs observations. Only fields read here are modeled.
#![forbid(unsafe_code)]

#[cfg(test)]
use crate::resolver;
pub use resolver::{Dex, Error, Key, Map};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::collections::VecDeque;

pub const EXTRA: usize = if cfg!(recording) { 0xb70 } else { 0 };

#[repr(C, align(8))]
pub struct Vault {
    pub opaque: [u8; 0xa0],
    pub owner: Key,
}

/// A deque must be sorted in logical order, even across its wrap point.
trait VaultLookup {
    fn index(rows: &VecDeque<(Key, Vault)>, key: &Key) -> Result<usize, usize>;
    fn contains(&self, key: &Key) -> bool;
    fn get(&self, key: &Key) -> Option<&Vault>;
}
impl VaultLookup for Map<Key, Vault> {
    fn index(rows: &VecDeque<(Key, Vault)>, key: &Key) -> Result<usize, usize> {
        rows.binary_search_by(|(address, _)| address.cmp(key))
    }

    fn contains(&self, key: &Key) -> bool {
        match self {
            Self::Ring(rows) => Self::index(rows, key).is_ok(),
            Self::Tree(rows) => rows.contains_key(key),
        }
    }

    fn get(&self, key: &Key) -> Option<&Vault> {
        match self {
            Self::Ring(rows) => Self::index(rows, key)
                .ok()
                .and_then(|index| rows.get(index))
                .map(|(_, vault)| vault),
            Self::Tree(rows) => rows.get_key_value(key).map(|(_, vault)| vault),
        }
    }
}

#[repr(C)]
pub struct Exchange {
    // Cell avoids assuming all the unseen state is immutable through a
    // shared reference. No mutation is performed by admission.
    pub prefix: Cell<[u8; 0x90]>,
    pub spot: Vec<[u64; 4]>,
    pub before_dexes: [u8; 0x7c0 + EXTRA - 0x90 - 24],
    pub dexes: Vec<Dex>,
    pub before_vaults: [u8; 0xa18 - 0x7c0 - 24],
    pub vaults: Map<Key, Vault>,
    pub before_allowed: [u8; 0x41e8 - 0xa18 - 32],
    pub allowed: BTreeMap<Key, ()>,
}

/// Follow successive owners until one is the caller or a lookup misses.
/// The observed loop assumes a terminating ownership chain.
#[inline(never)]
fn reaches(state: &Exchange, start: &Key, user: &Key) -> bool {
    #[cfg(test)]
    crate::replay::walk(start);
    let mut next = *start;
    while let Some(vault) = state.vaults.get(&next) {
        if vault.owner == *user {
            return true;
        }
        next = vault.owner;
    }
    false
}

#[inline(always)]
fn admit(liquidator: &Key, user: &Key, state: &Exchange) -> Result<(), Error> {
    #[cfg(test)]
    crate::replay::admission(liquidator);
    let candidate = *liquidator;
    if !state.allowed.contains_key(&candidate) {
        return Err(Error::Denied);
    }
    let same = *user == candidate;
    let permitted = same || state.vaults.contains(&{ *liquidator });
    if !permitted {
        return Err(Error::Denied);
    }
    if !same && !reaches(state, liquidator, user) {
        return Err(Error::Mismatch(*user, *liquidator));
    }
    Ok(())
}

#[inline(always)]
pub fn authorize(liquidator: &Key, user: &Key, state: &Exchange) -> Result<(), Error> {
    admit(liquidator, user, state)
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Key>() == 20);
    assert!(size_of::<Vault>() == 184);
    assert!(offset_of!(Vault, owner) == 0xa0);
    assert!(size_of::<(Key, Vault)>() == 208);
    assert!(offset_of!(Exchange, spot) == 0x90);
    assert!(offset_of!(Exchange, dexes) == 0x7c0 + EXTRA);
    assert!(size_of::<Dex>() == 0x510);
    assert!(offset_of!(Dex, marker) == 0x378);
    assert!(offset_of!(Exchange, vaults) == 0xa18 + EXTRA);
    assert!(offset_of!(Exchange, allowed) == 0x41e8 + EXTRA);
    assert!(size_of::<Result<(), Error>>() == 112);
};

#[inline(never)]
pub fn present<'a>(s: &'a BTreeMap<Key, ()>, k: &Key) -> Option<&'a ()> {
    s.get(k)
}

#[inline(never)]
pub fn has_vault(s: &Map<Key, Vault>, k: &Key) -> bool {
    s.contains(k)
}

// This second use in the central copy outlines both membership queries.
#[inline(always)]
pub fn other(
    liquidator: &Key,
    user: &Key,
    state: &Exchange,
    vaults: &Map<Key, Vault>,
) -> Result<(), Error> {
    #[cfg(test)]
    crate::replay::admission(liquidator);
    let candidate = *liquidator;
    if present(&state.allowed, &candidate).is_none() {
        return Err(Error::Denied);
    }
    let same = *user == candidate;
    let permitted = same || has_vault(vaults, &{ *liquidator });
    if !permitted {
        return Err(Error::Denied);
    }
    if !same && !reaches(state, liquidator, user) {
        return Err(Error::Mismatch(*user, *liquidator));
    }
    Ok(())
}
