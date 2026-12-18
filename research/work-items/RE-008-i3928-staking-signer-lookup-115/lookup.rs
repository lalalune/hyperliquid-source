#![allow(dead_code)]
mod l1_map {
    use std::collections::{BTreeMap, VecDeque, btree_map};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    pub enum Iter<'a, K, V> {
        Small(std::collections::vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }

    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);

        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
                Self::Large(rows) => rows.next(),
            }
        }
    }

    impl<K, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Self::Small(rows) => Iter::Small(rows.iter()),
                Self::Large(rows) => Iter::Large(rows.iter()),
            }
        }
    }
}
use l1_map::L1Map;
use std::collections::BTreeSet;

type Address = [u8; 20];
#[repr(C, align(8))]
pub struct Profile {
    prefix: [u8; 60],
    signer: Address,
    suffix: [u8; 8],
}

#[repr(C)]
pub struct State {
    prefix: [u8; 208],
    profiles: L1Map<Address, Profile>,
}

#[cfg(not(test))]
unsafe extern "Rust" {
    fn chain_set(chain: u8) -> &'static BTreeSet<Address>;
}

#[unsafe(no_mangle)]
pub fn is_foundation_signer(state: &State, chain: u8, signer: &Address) -> bool {
    for (key, profile) in state.profiles.iter() {
        if profile.signer == *signer {
            let owner = *key;
            return unsafe { chain_set(chain) }.contains(&owner);
        }
    }
    false
}

// The production edge is external. Only the test binary supplies synthetic sets.
#[cfg(test)]
unsafe fn chain_set(chain: u8) -> &'static BTreeSet<Address> {
    use std::sync::LazyLock;
    static ONE: LazyLock<BTreeSet<Address>> = LazyLock::new(|| BTreeSet::from([[2; 20]]));
    static EMPTY: BTreeSet<Address> = BTreeSet::new();
    if chain == 1 { &ONE } else { &EMPTY }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn row(key: u8, last: u8) -> (Address, Profile) {
        let mut signer = [9; 20];
        signer[19] = last;
        (
            [key; 20],
            Profile {
                prefix: [0; 60],
                signer,
                suffix: [0; 8],
            },
        )
    }

    #[test]
    fn ring_and_tree() {
        assert_eq!(std::mem::offset_of!(State, profiles), 0xd0);
        assert_eq!(std::mem::offset_of!(Profile, signer), 0x3c);
        assert_eq!(std::mem::size_of::<(Address, Profile)>(), 112);
        let mut ring = VecDeque::with_capacity(2);
        ring.push_back(row(0, 0));
        ring.push_back(row(1, 8));
        ring.pop_front();
        ring.push_back(row(2, 9));
        assert_eq!(ring.as_slices().1.len(), 1);
        for profiles in [
            L1Map::Small(ring),
            L1Map::Large((1..=65).map(|k| row(k, k + 7)).collect()),
        ] {
            let state = State {
                prefix: [0; 208],
                profiles,
            };
            assert!(is_foundation_signer(&state, 1, &[9; 20]));
            assert!(!is_foundation_signer(&state, 2, &[9; 20]));
            assert!(!is_foundation_signer(&state, 1, &[2; 20]));
            assert!(!is_foundation_signer(&state, 1, &row(1, 8).1.signer));
        }
    }

    #[test]
    fn empty_and_duplicate_signers() {
        for profiles in [
            L1Map::Small(VecDeque::new()),
            L1Map::Large(Default::default()),
            L1Map::Small(VecDeque::from([row(1, 9), row(2, 9)])),
            L1Map::Large([row(1, 9), row(2, 9)].into()),
        ] {
            let state = State {
                prefix: [0; 208],
                profiles,
            };
            assert!(!is_foundation_signer(&state, 1, &[9; 20]));
        }
    }
}
