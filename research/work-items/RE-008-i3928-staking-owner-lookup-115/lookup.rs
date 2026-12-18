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

#[repr(C)]
pub struct Lookup {
    found: bool,
    owner: Address,
}

#[unsafe(no_mangle)]
pub fn owner_of<'a>(dest: &'a mut Lookup, state: &State, signer: &Address) -> &'a mut Lookup {
    let profiles = state.profiles.iter();
    let mut iter = profiles;
    loop {
        let Some((key, p)) = iter.next() else { break };
        if p.signer == *signer {
            // The exclusive output cannot alias the borrowed profile map.
            // Copy one complete key, initializing the payload before the flag.
            dest.owner.copy_from_slice(key);
            dest.found = true;
            return dest;
        }
    }
    dest.found = false;
    dest
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn row(key: u8, last: u8) -> (Address, Profile) {
        let mut signer = [9; 20];
        signer[19] = last;
        let mut owner = [key; 20];
        owner[19] = !key;
        (
            owner,
            Profile {
                prefix: [0; 60],
                signer,
                suffix: [0; 8],
            },
        )
    }

    fn check(profiles: L1Map<Address, Profile>, expected: Option<u8>) {
        let state = State {
            prefix: [0; 208],
            profiles,
        };
        let mut dest = Lookup {
            found: expected.is_none(),
            owner: [0xaa; 20],
        };
        let ptr = std::ptr::addr_of!(dest);
        let hit = owner_of(&mut dest, &state, &[9; 20]);
        assert!(std::ptr::eq(ptr, hit));
        assert_eq!(hit.found, expected.is_some());
        assert_eq!(hit.owner, expected.map_or([0xaa; 20], |k| row(k, 9).0));
        let before = hit.owner;
        let miss = owner_of(&mut dest, &state, &[0; 20]);
        assert!(!miss.found);
        assert_eq!(miss.owner, before);
    }

    #[test]
    fn layout_and_wrap() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(State, profiles), 0xd0);
        assert_eq!(offset_of!(Profile, signer), 0x3c);
        assert_eq!(size_of::<(Address, Profile)>(), 112);
        assert_eq!(offset_of!(Lookup, owner), 1);
        assert_eq!(size_of::<Lookup>(), 21);
        let mut ring = VecDeque::with_capacity(2);
        ring.push_back(row(1, 9));
        ring.push_back(row(2, 8));
        ring.pop_front();
        ring.push_back(row(3, 9));
        assert_eq!(ring.as_slices().1.len(), 1);
        check(L1Map::Small(ring), Some(3));
        check(
            L1Map::Large(
                (1..=80)
                    .map(|k| row(k, if k == 80 { 9 } else { 8 }))
                    .collect(),
            ),
            Some(80),
        );
    }

    #[test]
    fn first_match_or_empty() {
        check(L1Map::Small(VecDeque::new()), None);
        check(L1Map::Large(Default::default()), None);
        check(L1Map::Small([row(3, 9), row(7, 9)].into()), Some(3));
        check(L1Map::Large([row(7, 9), row(3, 9)].into()), Some(3));
    }
}
