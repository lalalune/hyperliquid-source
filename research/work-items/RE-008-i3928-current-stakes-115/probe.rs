//! Reconstruct #3928 current stakes of owners whose signer is active.
#[cfg(not(test))]
mod allocator;
#[allow(dead_code)]
#[path = "../RE-012-node115-home-node-gate/model/l1/src/lib.rs"]
mod layout;
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod map;
use layout::Error;
use map::{Iter, L1Map};

type Address = [u8; 20];
type Amounts = L1Map<Address, u64>;
#[repr(C)]
pub struct Stake {
    minimum: u64,
    current: u64,
}
#[repr(C)]
pub struct State {
    limit: Option<usize>,
    stakes: L1Map<Address, Stake>,
    #[cfg(test)]
    profiles: std::collections::BTreeMap<Address, Address>,
    #[cfg(test)]
    weights: Amounts,
}
pub struct CurrentStakes(pub Amounts);

#[cfg(not(test))]
unsafe extern "Rust" {
    #[cfg_attr(wrong_builder, link_name = "different_builder")]
    fn active(view: &State, chain: u32, state: &State) -> Amounts;
    fn resolve(state: &State, owner: &Address) -> Result<Address, Error>;
}

// Keep the iterator wrapper and the map's ring/tree iterator separate.
struct Rows<'a>(Iter<'a, Address, Stake>);
impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Address, &'a Stake);
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
#[inline(always)]
fn rows(stakes: &L1Map<Address, Stake>) -> Rows<'_> {
    Rows(match stakes {
        L1Map::Small(ring) => Iter::Small(ring.iter()),
        L1Map::Large(tree) => Iter::Large(tree.iter()),
    })
}

// Sorted collection policy shared with staking identity batch 25.
#[inline(never)]
fn from_rows(mut pairs: Vec<(Address, u64)>) -> Amounts {
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs.dedup_by(|a, b| {
        if a.0 != b.0 {
            return false;
        }
        std::mem::swap(a, b);
        true
    });
    from_sorted(pairs)
}

#[inline]
fn from_sorted(pairs: Vec<(Address, u64)>) -> Amounts {
    if pairs.len() > 64 {
        L1Map::Large(pairs.into_iter().collect())
    } else {
        let mut ring = std::collections::VecDeque::from(pairs);
        ring.shrink_to_fit();
        L1Map::Small(ring)
    }
}

#[unsafe(no_mangle)]
pub fn project(chain: u32, state: &State) -> CurrentStakes {
    // The test implementations below provide these two external calls.
    let weights = unsafe { active(state, chain, state) };
    let pairs = rows(&state.stakes)
        .map(|(owner, stake)| {
            #[cfg(not(wrong_stake))]
            let amount = stake.current;
            #[cfg(wrong_stake)]
            let amount = stake.minimum;
            (*owner, amount)
        })
        .filter(|&(owner, _)| {
            let Some(signer) = unsafe { resolve(state, &owner) }.ok() else {
                return false;
            };
            match &weights {
                L1Map::Small(ring) => ring.binary_search_by(|(key, _)| key.cmp(&signer)).is_ok(),
                L1Map::Large(tree) => tree.contains_key(&signer),
            }
        })
        .collect();
    CurrentStakes(from_rows(pairs))
}
#[unsafe(no_mangle)]
pub fn discard(error: Error) {
    drop(error)
}

#[cfg(test)]
unsafe fn active(view: &State, chain: u32, state: &State) -> Amounts {
    assert_eq!(chain, 3);
    assert!(std::ptr::eq(view, state));
    state.weights.clone()
}
#[cfg(test)]
unsafe fn resolve(state: &State, owner: &Address) -> Result<Address, Error> {
    state.profiles.get(owner).copied().ok_or(Error::V149)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn address(i: u8) -> Address {
        let mut a = [0; 20];
        a[19] = i;
        a
    }

    #[test]
    fn current_stake_of_eligible_owner_only() {
        for n in [0u8, 1, 64, 65] {
            let profiles: std::collections::BTreeMap<_, _> =
                (0..=n).map(|i| (address(i), address(i + 100))).collect();
            let weights = from_rows(
                (0..n)
                    .map(|i| (address(i + 100), 0))
                    .chain([(address(n + 1), 1)])
                    .collect(),
            );
            // Owner n resolves outside the map. Owner n+1 has no profile,
            // despite being a key in the active signer map.
            for tree in [true, false] {
                let input = (0..=n + 1).map(|i| {
                    (
                        address(i),
                        Stake {
                            minimum: 77,
                            current: u64::MAX - i as u64,
                        },
                    )
                });
                let stakes = if tree {
                    L1Map::Large(input.collect())
                } else {
                    L1Map::Small(input.collect())
                };
                let state = State {
                    limit: None,
                    stakes,
                    profiles: profiles.clone(),
                    weights: weights.clone(),
                };
                let result = project(3, &state).0;
                assert_eq!(result.len(), n as usize);
                assert_eq!(result.is_large(), n > 64);
                for i in 0..n {
                    assert_eq!(result.get(&address(i)), Some(&(u64::MAX - i as u64)));
                }
            }
        }
    }

    #[test]
    fn stable_last_wins() {
        let result = from_rows(vec![(address(9), 1), (address(2), 2), (address(9), 0)]);
        assert_eq!(
            result.iter().map(|(k, v)| (k[19], *v)).collect::<Vec<_>>(),
            [(2, 2), (9, 0)]
        );
    }
}
