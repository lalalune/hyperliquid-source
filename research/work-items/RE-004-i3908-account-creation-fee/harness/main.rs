//! Rebuild of node #115 0x2bfad60: what a sender pays when the recipient has no account. MIT.
#![allow(dead_code)]
use base::{Address, Meta};
use map::Map;
use reserved::{is_reserved, is_reserved_1_to_3};
use std::hint::black_box;
use twos::TWOS;
mod map;
mod reserved;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
mod twos;

/// Perp dex of 0x510 bytes with its users at +0x60.
#[repr(C)]
pub struct Dex {
    a: [u64; 12],
    users: Map<[u64; 16]>,
    b: [u64; 141],
}
/// State with the metadata at +0x90, the spot users at +0x3f0 and the dexes at +0x7c0.
#[repr(C)]
pub struct State {
    a: [u64; 18],
    meta: Meta,
    b: [u64; 102],
    spot_users: Map<[u64; 11]>,
    c: [u64; 113],
    dexs: Vec<Dex>,
    user: User,
}
#[repr(C)]
pub struct User {
    a: [u8; 0x3e],
    flag: bool,
}

/// Boundary for 0x2a8a770.
#[inline(never)]
pub fn user(state: &State, a: Address) -> &User {
    black_box(&a);
    &state.user
}

/// Boundary for 0x4717440.
#[allow(deprecated)]
#[inline(never)]
pub fn hash(keys: map::Keys, a: &Address) -> u64 {
    let mut h = std::hash::SipHasher::new_with_keys(keys.k0, keys.k1);
    std::hash::Hash::hash(a, &mut h);
    std::hash::Hasher::finish(&h)
}

/// The fee, and whether the sender is the deployer of token 0.
#[inline(never)]
pub fn creation_fee(state: &State, from: &Address, to: &Address) -> (u64, bool) {
    if is_reserved_1_to_3(to) {
        return (0, false);
    }
    if !user(state, *from).flag {
        if exists(state, to) {
            return (0, false);
        }
        if spot_meta::token(&state.meta, 0).deployer.is_some_and(|deployer| *from == deployer) {
            return (0, true);
        }
    }
    if is_reserved_1_to_3(from) {
        return (0, false);
    }
    (1_000_000, false)
}

#[inline]
fn exists(state: &State, a: &Address) -> bool {
    state.dexs.iter().any(|dex| dex.users.contains(*a)) || state.spot_users.contains(*a) || *a == TWOS || is_reserved(0, a)
}

fn main() {
    black_box(creation_fee as fn(&State, &Address, &Address) -> (u64, bool));
}

#[cfg(test)]
mod tests {
    use super::*;
    const FROM: Address = Address([7; 20]);
    const TO: Address = Address([9; 20]);
    const FEE: (u64, bool) = (1_000_000, false);
    const FREE: (u64, bool) = (0, false);

    fn addresses(n: u8, last: Option<Address>) -> Vec<Address> {
        (0..n).map(|i| Address([100 + i; 20])).chain(last).collect()
    }
    fn reserved(kind: u8) -> Address {
        let mut a = [0; 20];
        (a[0], a[19]) = (0x20, kind);
        Address(a)
    }
    fn state(dexs: Vec<Vec<Address>>, spot: Vec<Address>, deployer: Option<Address>, flag: bool) -> State {
        let dex = |users: Vec<Address>| Dex { a: [0; 12], users: Map::build(users.into_iter().map(|u| (u, [0; 16])).collect()), b: [0; 141] };
        let token = base::Token { pre: [0; 0x12c], deployer, rest: [0; 23] };
        State {
            a: [0; 18],
            meta: Meta { spots: Vec::new(), tokens: vec![token] },
            b: [0; 102],
            spot_users: Map::build(spot.into_iter().map(|u| (u, [0; 11])).collect()),
            c: [0; 113],
            dexs: dexs.into_iter().map(dex).collect(),
            user: User { a: [0; 0x3e], flag },
        }
    }

    #[test]
    fn unknown_recipient_costs_the_fee() {
        for n in [0, 1, 3] {
            assert_eq!(creation_fee(&state(vec![addresses(n, None); 2], addresses(n, None), None, false), &FROM, &TO), FEE);
        }
    }
    #[test]
    fn user_of_any_dex_or_of_spot_is_free() {
        for n in [0, 1, 3] {
            let with = addresses(n, Some(TO));
            assert_eq!(creation_fee(&state(vec![vec![], with.clone()], vec![], None, false), &FROM, &TO), FREE);
            assert_eq!(creation_fee(&state(vec![], with.clone(), None, false), &FROM, &TO), FREE);
            // With the sender's flag set, the recipient is not looked up.
            assert_eq!(creation_fee(&state(vec![], with, None, true), &FROM, &TO), FEE);
        }
    }
    #[test]
    fn reserved_addresses_are_free() {
        let s = |flag| state(vec![], vec![], None, flag);
        for kind in 1..4 {
            assert_eq!(creation_fee(&s(true), &FROM, &reserved(kind)), FREE);
            assert_eq!(creation_fee(&s(true), &reserved(kind), &TO), FREE);
        }
        for a in [reserved(0), TWOS] {
            assert_eq!(creation_fee(&s(false), &FROM, &a), FREE);
            assert_eq!(creation_fee(&s(true), &FROM, &a), FEE);
        }
    }
    #[test]
    fn deployer_of_token_0_is_flagged() {
        assert_eq!(creation_fee(&state(vec![], vec![], Some(FROM), false), &FROM, &TO), (0, true));
        assert_eq!(creation_fee(&state(vec![], vec![], Some(TO), false), &FROM, &TO), FEE);
        assert_eq!(creation_fee(&state(vec![], vec![], Some(FROM), true), &FROM, &TO), FEE);
    }
}
