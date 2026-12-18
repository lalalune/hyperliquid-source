// SPDX-License-Identifier: MIT
// Based on staking identity batches 13 and 25. Layout stand-ins.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);
pub mod l1_map {

    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    impl<K, V> Default for L1Map<K, V> {
        fn default() -> Self {
            Self::Small(VecDeque::new())
        }
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline(always)]
        fn sort(rows: &mut [(K, V)]) {
            rows.sort_by(|(a, _), (b, _)| a.cmp(b));
        }
        #[inline(always)]
        fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
            if vec.len() > 64 {
                Self::Large(vec.into_iter().collect())
            } else {
                let mut d = VecDeque::from(vec);
                d.shrink_to_fit();
                Self::Small(d)
            }
        }
    }

    impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
        #[inline(never)]
        fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
            let mut vec: Vec<(K, V)> = iter.into_iter().collect();
            Self::sort(&mut vec);
            vec.dedup_by(|a, b| {
                if a.0 == b.0 {
                    std::mem::swap(a, b);
                    true
                } else {
                    false
                }
            });
            Self::from_sorted_vec(vec)
        }
    }

    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        fn size_hint(&self) -> (usize, Option<usize>) {
            match self {
                Self::Small(r) => r.size_hint(),
                Self::Large(t) => t.size_hint(),
            }
        }
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next().map(|(k, v)| (k, v)),
                Self::Large(r) => tree_step(r),
            }
        }
    }
    /// Contract.
    #[inline(always)]
    pub fn tree_step<'a, K, V>(r: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        r.next()
    }
    /// Contract.
    #[inline(always)]
    pub fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(a, _)| a.cmp(k))
    }
    pub enum Occupied<'a, K, V> {
        Large(btree_map::OccupiedEntry<'a, K, V>),
        Small {
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
        },
    }
    pub enum Vacant<'a, K, V> {
        Large(btree_map::VacantEntry<'a, K, V>),
        Small {
            key: K,
            rows: &'a mut VecDeque<(K, V)>,
            at: usize,
        },
    }
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                Self::Small(d) => Iter::Small(d.iter()),
                Self::Large(m) => Iter::Large(m.iter()),
            }
        }
        #[inline]
        pub fn get(&self, k: &K) -> Option<&V> {
            match self {
                Self::Small(d) => {
                    let i = position(d, k).ok()?;
                    d.get(i).map(|(_, v)| v)
                }
                Self::Large(m) => m.get(k),
            }
        }
        #[inline]
        pub fn contains_key(&self, k: &K) -> bool {
            match self {
                Self::Small(d) => position(d, k).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
        /// Contract.
        #[inline(never)]
        pub fn entry(&mut self, k: K) -> Entry<'_, K, V> {
            match self {
                Self::Large(m) => match m.entry(k) {
                    btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                    btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
                },
                Self::Small(d) => match position(d, &k) {
                    Ok(at) => Entry::Occupied(Occupied::Small { rows: d, at }),
                    Err(at) => Entry::Vacant(Vacant::Small {
                        key: k,
                        rows: d,
                        at,
                    }),
                },
            }
        }
    }
    impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
        /// Contract.
        #[inline(never)]
        pub fn or_default(self) -> &'a mut V {
            match self {
                Entry::Occupied(Occupied::Large(e)) => e.into_mut(),
                Entry::Occupied(Occupied::Small { rows, at }) => &mut rows[at].1,
                Entry::Vacant(Vacant::Large(e)) => e.insert(V::default()),
                Entry::Vacant(Vacant::Small { key, rows, at }) => {
                    rows.insert(at, (key, V::default()));
                    &mut rows[at].1
                }
            }
        }
    }
}
pub mod wei {
    #[repr(C)]
    pub struct CodeLine {
        file: &'static str,
        line: u32,
        column: u32,
    }
    unsafe extern "Rust" {
        fn report(severity: u8, at: &CodeLine);
    }
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    pub struct Wei(pub u64);
    impl Wei {
        pub fn add(&mut self, r: Wei) {
            *self = self.plus(r);
        }
        pub fn minus(self, r: Wei) -> Wei {
            match self.0.checked_sub(r.0) {
                Some(x) => Wei(x),
                None => {
                    unsafe {
                        report(
                            0,
                            &CodeLine {
                                file: "l1/src/qtys/impl_wei.rs",
                                line: 6,
                                column: 1,
                            },
                        )
                    };
                    Wei(0)
                }
            }
        }
        pub fn plus(self, r: Wei) -> Wei {
            match self.0.checked_add(r.0) {
                Some(x) => Wei(x),
                None => {
                    unsafe {
                        report(
                            0,
                            &CodeLine {
                                file: "l1/src/qtys/mod.rs",
                                line: 835,
                                column: 1,
                            },
                        )
                    };
                    Wei(self.0.saturating_add(r.0))
                }
            }
        }
        /// A fraction outside 0..=1.01 gives nothing.
        pub fn times(self, f: f64) -> Wei {
            if !(0.0..=1.01).contains(&f) {
                return Wei(0);
            }
            Wei(to_u64(self.0 as f64 * f))
        }
    }
    /// 2^64.
    pub const TOP: f64 = 18446744073709551616.0;
    pub fn to_u64(x: f64) -> u64 {
        bound(x) as u64
    }
    pub fn bound(x: f64) -> f64 {
        if !x.is_finite() {
            return 0.0;
        }
        if x < 0.0 || x > TOP {
            return x.clamp(0.0, TOP);
        }
        x
    }
}

pub fn sorted(rows: Vec<(Address, Option<wei::Wei>)>) -> l1_map::L1Map<Address, Option<wei::Wei>> {
    rows.into_iter().collect()
}
