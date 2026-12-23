// SPDX-License-Identifier: MIT
// Adapted from RE-008-node115-staking-identity-batch-{5,18} and RE-008-staking-vote-locks-4221ca0.
#![allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
pub mod time {
    #[cfg(test)]
    pub fn stamp() -> Moment {
        Moment {
            date: Date(NonZeroI32::new(1).unwrap()),
            time: Time { secs: 2, frac: 3 },
        }
    }
    use std::num::NonZeroI32;
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Date(NonZeroI32);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Time {
        secs: u32,
        frac: u32,
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Moment {
        date: Date,
        time: Time,
    }
}
/// The node's map: a sorted ring while small, a B-tree once large. Method forms
/// follow RE-001-node115-alt-l1map-rows.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque, btree_map};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    use std::collections::vec_deque;
    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }

    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);

        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
                Self::Large(rows) => tree_step(rows),
            }
        }
    }

    #[inline(never)]
    fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        rows.next()
    }

    pub struct Values<'a, K, V>(Iter<'a, K, V>);

    impl<'a, K, V> Iterator for Values<'a, K, V> {
        type Item = &'a V;

        #[inline]
        fn next(&mut self) -> Option<&'a V> {
            self.0.next().map(|(_, v)| v)
        }
    }

    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(rows) => rows
                    .get(rows.binary_search_by(|(k, _)| k.cmp(key)).ok()?)
                    .map(|(_, v)| v),
                Self::Large(rows) => rows.get(key),
            }
        }

        #[inline]
        fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Self::Small(rows) => Iter::Small(rows.iter()),
                Self::Large(rows) => Iter::Large(rows.iter()),
            }
        }

        pub fn values(&self) -> Values<'_, K, V> {
            Values(self.iter())
        }
    }
}
mod governance {
    use super::{Address, l1_map::L1Map, time::Moment};
    #[repr(C)]
    pub struct Delegations(
        pub(crate) L1Map<Address, L1Map<Address, Delegation>>,
        // Unobserved remainder of the original 64-byte member.
        pub(crate) [u64; 4],
    );

    pub struct Delegation {
        pub(crate) wei: u64,
        pub(crate) locked_until: Moment,
    }
}
mod staking {
    use super::{Address, governance::Delegations};

    use super::{governance::Delegation, l1_map::Values};
    #[inline(never)]
    pub fn checked_sum(rows: Values<'_, Address, Delegation>) -> Option<u64> {
        rows.map(|row| Some(row.wei))
            .try_fold(0u64, |total, wei| total.checked_add(wei?))
    }

    /// Zero when the user has no row, and also when the sum overflows.
    #[unsafe(no_mangle)]
    pub fn delegated_wei(delegations: &Delegations, user: Address) -> u64 {
        delegations
            .0
            .get(&user)
            .and_then(|rows| checked_sum(rows.values()))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, governance::*, l1_map::L1Map, staking::delegated_wei};
    use std::mem::{offset_of, size_of};

    fn map<V>(large: bool, rows: impl Iterator<Item = (Address, V)>) -> L1Map<Address, V> {
        if large {
            L1Map::Large(rows.collect())
        } else {
            L1Map::Small(rows.collect())
        }
    }

    #[test]
    fn user_totals() {
        assert_eq!(size_of::<Delegations>(), 64);
        assert_eq!(size_of::<Delegation>(), 24);
        assert_eq!(offset_of!(Delegation, locked_until), 8);
        let user = Address([17; 20]);
        for outer in [false, true] {
            for inner in [false, true] {
                for amounts in [
                    vec![],
                    vec![0],
                    vec![u64::MAX - 1, 1],
                    vec![u64::MAX, 1, 7],
                    (1..=128).collect(),
                ] {
                    let sum: u128 = amounts.iter().map(|&n| u128::from(n)).sum();
                    let rows = map(
                        inner,
                        amounts.into_iter().enumerate().map(|(i, wei)| {
                            (
                                Address([i as u8; 20]),
                                Delegation {
                                    wei,
                                    locked_until: super::time::stamp(),
                                },
                            )
                        }),
                    );
                    let d = Delegations(map(outer, [(user, rows)].into_iter()), [0; 4]);
                    assert_eq!(delegated_wei(&d, user), u64::try_from(sum).unwrap_or(0));
                    assert_eq!(delegated_wei(&d, Address([18; 20])), 0);
                }
            }
        }
    }
}
