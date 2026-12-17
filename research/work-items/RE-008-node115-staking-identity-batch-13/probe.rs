//! Reward staging step: one validator's reward, moved from the reserve.
//! Names are ours. Functions marked "contract" have opaque or stand-in bodies.
//!
//! The modules compile in their own codegen units and are inlined at ThinLTO
//! time, as they appear to be in the node.
#![allow(dead_code)]
use std::hint::black_box;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
pub mod l1_map {
    use super::black_box;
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
    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }
    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next().map(|(k, v)| (k, v)),
                Self::Large(r) => tree_step(r),
            }
        }
    }
    /// Contract.
    #[inline(never)]
    pub fn tree_step<'a, K, V>(r: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        r.next()
    }
    /// Contract.
    #[inline(never)]
    pub fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        black_box((d, k));
        black_box(Ok(0))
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
        pub fn entry(&mut self, mut k: K) -> Entry<'_, K, V> {
            black_box(&mut k);
            match self {
                Self::Large(m) => match m.entry(k) {
                    btree_map::Entry::Vacant(e) => Entry::Vacant(Vacant::Large(e)),
                    btree_map::Entry::Occupied(e) => Entry::Occupied(Occupied::Large(e)),
                },
                Self::Small(d) => match position(d, &k) {
                    Ok(at) => Entry::Occupied(Occupied::Small { rows: d, at }),
                    Err(at) => Entry::Vacant(Vacant::Small { key: k, rows: d, at }),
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
pub mod staking {
    use super::{l1_map::*, wei::*, *};
    use std::collections::{BTreeSet, VecDeque, btree_map};
    pub struct Stake {
        pub wei: Wei,
        pub other: Wei,
    }
    #[repr(C)]
    pub struct Profile {
        name: String,
        description: String,
        commission: u64,
        ip: [u8; 4],
        signer: Address,
        tail: [u8; 8],
    }
    /// Keeps the iterator step out of line.
    #[inline(never)]
    fn drain<I: Iterator<Item = (Address, Option<Wei>)>>(it: &mut I) -> u64 {
        let mut n = 0;
        let Some(a) = it.next() else { return 1 };
        black_box(a);
        while let Some((a, w)) = it.next() {
            black_box(a);
            n += w.map_or(0, |w| w.0);
            if n == 7 {
                black_box(it.next());
            }
        }
        n
    }
    #[repr(C)]
    pub struct Staking {
        a: [u64; 26],
        profiles: L1Map<Address, Profile>,
        b: [u64; 18],
        jailed: BTreeSet<Address>,
        c: [u64; 9],
        reserve: Option<Wei>,
        staged: L1Map<Address, Wei>,
    }
    impl Staking {
        #[unsafe(no_mangle)]
        pub fn run(
            &mut self,
            stakes: &L1Map<Address, Stake>,
            active: &L1Map<Address, u64>,
            rate: f64,
        ) -> u64 {
            let mut it = stakes.iter().map(|(u, s)| (*u, s.wei)).map(|(user, wei)| {
                let Some(p) = self.profiles.get(&user) else {
                    return (user, None);
                };
                let signer = p.signer;
                if !active.contains_key(&signer) || self.jailed.contains(&signer) {
                    return (user, None);
                }
                let reward = wei.times(rate);
                if reward != Wei(0) {
                    if let Some(reserve) = self.reserve.as_mut() {
                        let row = self.staged.entry(user).or_default();
                        let before = *reserve;
                        *reserve = before.minus(reward);
                        row.add(Wei(before.0 - reserve.0));
                    }
                }
                (user, Some(reward))
            });
            drain(&mut it)
        }
    }
    #[unsafe(no_mangle)]
    pub fn keep(
        a: &mut btree_map::Iter<'static, Address, Stake>,
        b: &VecDeque<(Address, Profile)>,
        c: &VecDeque<(Address, u64)>,
        k: &Address,
        d: &mut L1Map<Address, Wei>,
    ) -> bool {
        d.entry(*k).or_default().0 == 1
            && tree_step(a).is_some()
            && position(b, k).is_ok()
            && position(c, k).is_ok()
    }
}
