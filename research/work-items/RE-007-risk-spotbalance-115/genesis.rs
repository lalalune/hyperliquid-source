//! RE-007 #3916. Linux x86-64 node #115 0x3bfa400, static reconstruction.
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Address = [u8; 20];
// Sorted ring or B-tree, as in the existing spot guard model.
enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> Map<K, V> {
    #[inline(always)]
    fn search(ring: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        ring.binary_search_by(|(key, _)| key.cmp(k))
    }
    #[inline(always)]
    fn get(&self, k: &K) -> Option<&V> {
        match self {
            Self::Small(ring) => Self::search(ring, k)
                .ok()
                .and_then(|i| ring.get(i))
                .map(|r| &r.1),
            Self::Large(tree) => tree.get(k),
        }
    }
}

#[repr(C)]
struct Genesis {
    user: Map<Address, u64>,
    token: Map<usize, u64>,
    blacklist: BTreeSet<Address>,
}

#[repr(C)]
struct Spot {
    head: [u8; 0x4f0],
    genesis: Map<usize, Genesis>,
}

// This validator sees a 48-byte input stride and reads its first 20 bytes.
// The separate balance writer sees repacked 32-byte rows.
#[repr(C)]
struct UserAmount {
    user: Address,
    rest: [u8; 28],
}

// Only the static message variant and success niche are used here.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[repr(u16)]
enum ResultCode {
    Envelope([u128; 6]) = 0,
    Message(&'static str) = 0xee,
    Last = 0x1a1,
}

#[inline(never)]
fn validate(
    s: &Spot,
    k: usize,
    users: &[UserAmount],
    existing: &[(usize, u64)],
    update: Option<&Vec<(Address, bool)>>,
) -> Result<(), ResultCode> {
    use ResultCode::*;
    if let Some(update) = update {
        if update.len() > 1000 {
            return Err(Message("blacklist users to update exceeds 1000"));
        }
        if !users.is_empty() || !existing.is_empty() {
            return Err(Message("cannot update blacklist users when either user_and_wei or existing_token_and_wei is non-empty"));
        }
    } else {
        let blacklist = match s.genesis.get(&k) {
            Some(g) => g.blacklist.clone(),
            None => BTreeSet::new(),
        };
        for row in users {
            let address = row.user;
            if blacklist.contains(&address) {
                return Err(Message("cannot update token genesis balance for blacklisted user(s), either remove blacklisted user(s) from user_and_wei or remove the relevant user(s) from the blacklist"));
            }
        }
    }
    Ok(())
}

// A second B-tree consumer keeps dying_next out of line across the
// two destructor paths, as in #115. No captured program is linked.
#[inline(never)]
fn consume(t: BTreeSet<Address>) {
    for k in t {
        std::hint::black_box(k);
    }
}
fn main() {
    std::hint::black_box(consume as fn(BTreeSet<Address>));
    std::hint::black_box(
        Map::<usize, Genesis>::search
            as fn(&VecDeque<(usize, Genesis)>, &usize) -> Result<usize, usize>,
    );
    std::hint::black_box(
        validate
            as fn(
                &Spot,
                usize,
                &[UserAmount],
                &[(usize, u64)],
                Option<&Vec<(Address, bool)>>,
            ) -> Result<(), ResultCode>,
    );
}

#[cfg(test)]
mod genesis_tests;
