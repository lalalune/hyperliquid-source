//! #3928, node 115. The predicate of the current-stake projection.
#[allow(dead_code)]
#[path = "../RE-012-node115-home-node-gate/model/l1/src/lib.rs"]
mod layout;
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod map;
use layout::Error;
use map::L1Map;

type Address = [u8; 20];
type Amounts = L1Map<Address, u64>;

// Only a shared reference crosses the profile lookup boundary.
#[repr(C)]
pub struct View {
    #[cfg(not(test))]
    opaque: u64,
    #[cfg(test)]
    profiles: std::collections::BTreeMap<Address, Address>,
}

#[cfg(not(test))]
unsafe extern "Rust" {
    #[cfg_attr(wrong_resolver, link_name = "other_lookup")]
    fn resolve(view: &View, owner: &Address) -> Result<Address, Error>;
}

#[cfg(test)]
unsafe fn resolve(view: &View, owner: &Address) -> Result<Address, Error> {
    view.profiles.get(owner).copied().ok_or(Error::V149)
}

// A filter stores the two borrows. The adapter passes its predicate by reference.
#[unsafe(no_mangle)]
pub fn selected(captures: &mut &mut (&View, &Amounts), row: &(Address, u64)) -> bool {
    let (state, active) = **captures;
    let owner = row.0;
    // The compile-only object leaves this symbol undefined. Tests link a local model.
    let Ok(signer) = (unsafe { resolve(state, &owner) }) else {
        return false;
    };
    #[cfg(wrong_key)]
    let signer = {
        let _ = signer;
        owner
    };
    match active {
        L1Map::Small(ring) => ring.binary_search_by(|(key, _)| key.cmp(&signer)).is_ok(),
        L1Map::Large(tree) => tree.contains_key(&signer),
    }
}

// Second use to keep the shared error destructor out of line.
#[unsafe(no_mangle)]
pub fn cleanup(error: Error) {
    drop(error);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn key(last: u8) -> Address {
        let mut a = [0; 20];
        a[19] = last;
        a
    }

    #[test]
    fn membership_uses_resolved_address_not_stake_or_owner() {
        assert_eq!(size_of::<Result<Address, Error>>(), 120);
        let view = View {
            profiles: BTreeMap::from([(key(1), key(2)), (key(2), key(3)), (key(3), key(254))]),
        };
        let mut ring = VecDeque::with_capacity(128);
        ring.extend((0..127).map(|n| (key(n), 0)));
        for _ in 0..127 {
            ring.pop_front();
        }
        ring.extend((1..=127).map(|i| (key(i * 2), 0)));
        assert!(!ring.as_slices().1.is_empty());
        let tree = ring.iter().copied().collect();
        for active in [L1Map::Small(ring), L1Map::Large(tree)] {
            let mut captures = (&view, &active);
            for stake in [0, u64::MAX] {
                for (owner, expected) in [(1, true), (2, false), (3, true), (4, false)] {
                    assert_eq!(selected(&mut &mut captures, &(key(owner), stake)), expected);
                }
            }
        }
        for empty in [L1Map::default(), L1Map::Large(BTreeMap::new())] {
            assert!(!selected(&mut &mut (&view, &empty), &(key(1), 42)));
        }
    }
}
