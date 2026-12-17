use std::collections::BTreeSet;
use types::{Exchange, Key as AdmissionKey, Market};
type Address = [u8; 20];
type Selection = BTreeSet<AdmissionKey>;
#[path = "../../../../src/action-dispatch/src/checks/freeze.rs"]
mod freeze;

impl freeze::FreezeLookup for Exchange {
    fn token(&self, user: &Address, index: usize) -> bool {
        self.spot.frozen(user, index)
    }
    fn pair(&self, user: Address, index: usize) -> bool {
        self.spot.pair(user, index)
    }
}

#[repr(u16)]
pub enum Error {
    First = 0,
    Frozen = 0x16e,
    Other([u128; 6]) = 417,
}

#[inline(never)]
fn check_frozen(ctx: &Exchange, user: &Address, keys: &Selection) -> Result<(), Error> {
    freeze::check(ctx, user, keys, Error::Frozen)
}

pub fn accepted(ctx: &Exchange, user: &Address, keys: &Selection) -> bool {
    check_frozen(ctx, user, keys).is_ok()
}

#[test]
fn both_tables_and_short_circuit() {
    use AdmissionKey::*;
    let user = [7; 20];
    let state = types::fixture(user);
    assert_eq!(std::mem::size_of::<AdmissionKey>(), 16);
    assert_eq!(std::mem::size_of::<types::Token>(), 0x158);
    assert_eq!(std::mem::offset_of!(Exchange, spot), 0x90);
    for count in [0, 1, 11, 12, 96, 2048] {
        let mut keys: Selection = (0..count).map(Dex).collect();
        assert!(accepted(&state, &user, &keys));
        keys.extend([
            Market(types::Market::Perp(99)),
            Token(0),
            Token(2),
            Outcome,
            Explicit(true),
        ]);
        assert!(accepted(&state, &user, &keys));
        for key in [Market(types::Market::Spot(0)), Token(1)] {
            keys.insert(key);
            assert!(!accepted(&state, &user, &keys));
            let mut other = user;
            other[19] ^= 1;
            assert!(accepted(&state, &other, &keys));
            keys.remove(&key);
        }
        keys.insert(Market(types::Market::Spot(1)));
        keys.insert(Token(usize::MAX));
        assert!(!accepted(&state, &user, &keys));
    }
}

#[test]
#[should_panic(expected = "Option::unwrap()")]
fn invalid_token() {
    let user = [7; 20];
    accepted(
        &types::fixture(user),
        &user,
        &Selection::from([AdmissionKey::Token(3)]),
    );
}

// Observe the actual niche encodings in the optimized object.
#[inline(never)]
pub fn encode(i: usize, flag: bool) -> [AdmissionKey; 6] {
    [
        AdmissionKey::Market(Market::Perp(i)),
        AdmissionKey::Market(Market::Spot(i)),
        AdmissionKey::Dex(i),
        AdmissionKey::Token(i),
        AdmissionKey::Outcome,
        AdmissionKey::Explicit(flag),
    ]
}
