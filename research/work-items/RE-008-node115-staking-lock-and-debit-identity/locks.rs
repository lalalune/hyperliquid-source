// SPDX-License-Identifier: MIT
// 0x4221ca0, with its voting caller. Adapted from RE-008-node115-staking-identity-batch-18
// and RE-008-staking-vote-locks-4221ca0.
//! One node #115 function from `l1/src/staking.rs`: cast a vote on a governance
//! proposal. Names are ours. "Contract" marks a stand-in for a routine this
//! packet does not match.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct ProposalId([u8; 32]);

pub mod time {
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
    use std::collections::vec_deque;

    pub enum RowsMut<'a, K, V> {
        Small(vec_deque::IterMut<'a, (K, V)>),
        Large(btree_map::IterMut<'a, K, V>),
    }

    impl<'a, K, V> Iterator for RowsMut<'a, K, V> {
        type Item = (&'a K, &'a mut V);

        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(rows) => rows.next().map(|(k, v)| (&*k, v)),
                Self::Large(rows) => rows.next(),
            }
        }
    }

    impl<K: Ord, V> L1Map<K, V> {
        pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
            self.iter_mut().map(|(_, v)| v)
        }
        #[inline]
        pub fn iter_mut(&mut self) -> RowsMut<'_, K, V> {
            match self {
                Self::Small(rows) => RowsMut::Small(rows.iter_mut()),
                Self::Large(rows) => RowsMut::Large(rows.iter_mut()),
            }
        }
    }
    impl<'a, K: Ord, V> IntoIterator for &'a mut L1Map<K, V> {
        type Item = (&'a K, &'a mut V);
        type IntoIter = RowsMut<'a, K, V>;
        fn into_iter(self) -> RowsMut<'a, K, V> {
            self.iter_mut()
        }
    }

    use std::collections::{BTreeMap, VecDeque, btree_map};
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }
    pub enum Entry<'a, K, V> {
        Vacant(Vacant<'a, K, V>),
        Occupied(Occupied<'a, K, V>),
    }
    pub enum Vacant<'a, K, V> {
        Small {
            map: &'a mut VecDeque<(K, V)>,
            idx: usize,
            key: K,
        },
        Large(btree_map::VacantEntry<'a, K, V>),
    }
    pub enum Occupied<'a, K, V> {
        Small {
            map: &'a mut VecDeque<(K, V)>,
            idx: usize,
        },
        Large(btree_map::OccupiedEntry<'a, K, V>),
    }
    fn position<K: Ord, V>(d: &VecDeque<(K, V)>, k: &K) -> Result<usize, usize> {
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn contains_key(&self, k: &K) -> bool {
            match self {
                Self::Small(d) => position(d, k).is_ok(),
                Self::Large(m) => m.contains_key(k),
            }
        }
        #[inline]
        pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
            match self {
                Self::Small(d) => match position(d, k) {
                    Ok(i) => d.get_mut(i).map(|(_, v)| v),
                    Err(_) => None,
                },
                Self::Large(m) => m.get_mut(k),
            }
        }
        #[inline]
        pub fn insert(&mut self, key: K, value: V) -> Option<V> {
            let put = |entry: Entry<'_, K, V>| match entry {
                Entry::Vacant(entry) => {
                    entry.insert(value);
                    None
                }
                Entry::Occupied(entry) => Some(std::mem::replace(entry.into_mut(), value)),
            };
            put(self.entry(key))
        }
        /// Back to a ring when a tree has become small.
        #[inline]
        fn demote(&mut self, n: usize) {
            if let Self::Large(tree) = self
                && tree.len() < n
            {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        #[inline]
        pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
            self.demote(32);
            let position = if let Self::Small(rows) = self {
                let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
                if position.is_err() && rows.len() >= 64 {
                    *self = Self::Large(std::mem::take(rows).into_iter().collect());
                }
                Some(position)
            } else {
                None
            };
            match self {
                Self::Small(rows) => match position.expect("compact map was searched") {
                    Ok(idx) => Entry::Occupied(Occupied::Small { map: rows, idx }),
                    Err(idx) => Entry::Vacant(Vacant::Small {
                        map: rows,
                        idx,
                        key,
                    }),
                },
                Self::Large(tree) => match tree.entry(key) {
                    btree_map::Entry::Vacant(entry) => Entry::Vacant(Vacant::Large(entry)),
                    btree_map::Entry::Occupied(entry) => Entry::Occupied(Occupied::Large(entry)),
                },
            }
        }
    }
    impl<'a, K: Ord, V> Occupied<'a, K, V> {
        #[inline(always)]
        pub fn into_mut(self) -> &'a mut V {
            match self {
                Self::Small { map, idx } => row_value(map, idx),
                Self::Large(entry) => entry.into_mut(),
            }
        }
    }
    /// The one bounds check that all ring borrows share (`entry.rs:64:17`).
    #[inline]
    fn row_value<'a, K, V>(map: &'a mut VecDeque<(K, V)>, idx: usize) -> &'a mut V {
        &mut map.get_mut(idx).expect("Out of bounds access").1
    }
    impl<'a, K: Ord, V> Vacant<'a, K, V> {
        #[inline(always)]
        pub fn insert(self, value: V) -> &'a mut V {
            match self.insert_entry(value) {
                Occupied::Small { map, idx } => row_value(map, idx),
                Occupied::Large(entry) => entry.into_mut(),
            }
        }
        #[inline(always)]
        pub fn insert_entry(self, value: V) -> Occupied<'a, K, V> {
            if let Self::Small { map, idx, key } = self {
                map.insert(idx, (key, value));
                return Occupied::Small { map, idx };
            }
            let Self::Large(entry) = self else {
                unreachable!()
            };
            Occupied::Large(entry.insert_entry(value))
        }
    }
}
pub mod wei {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
    pub struct Wei(pub u64);
    impl Wei {
        /// Four times the weight, unless that overflows.
        pub fn boosted(self) -> Wei {
            self.0.checked_mul(4).map_or(self, Wei)
        }
    }
}
pub mod governance {
    use super::{Address, ProposalId, l1_map::L1Map, time::Moment, wei::Wei};

    #[repr(u16)]
    pub enum UserError {
        Wide([u128; 6]) = 0,
        Missing = 0x114,
        Voted = 0x115,
        Stake = 0x116,
        Ended = 0x117,
        Last = 0x1a1,
    }
    #[derive(Clone, Copy)]
    pub struct Vote {
        weight: Wei,
        choice: u8,
    }
    pub struct Proposal {
        title: String,
        description: String,
        end: Moment,
        votes: L1Map<Address, Vote>,
        user: Address,
        quorum: Wei,
        kind: u8,
    }
    pub struct Account {
        wei: Wei,
        locked_until: Option<Moment>,
    }
    #[repr(C)]
    pub struct Delegations(
        pub(crate) L1Map<Address, L1Map<Address, Delegation>>,
        // Unobserved remainder of the original 64-byte member.
        pub(crate) [u64; 4],
    );

    pub(crate) struct Delegation {
        pub(crate) wei: u64,
        pub(crate) locked_until: Moment,
    }

    #[repr(C)]
    pub struct Staking {
        a: [u64; 30],
        delegations: Delegations,
        proposals: L1Map<ProposalId, Proposal>,
        b: [u64; 27],
        accounts: L1Map<Address, Account>,
    }
    unsafe extern "Rust" {
        /// Contract: the user's total delegated stake, 0x4221a90.
        safe fn delegated(s: &Delegations, user: Address) -> Wei;
    }
    impl Staking {
        /// 0x3c33f10
        #[unsafe(no_mangle)]
        pub fn vote(
            &mut self,
            user: &Address,
            id: &ProposalId,
            choice: u8,
            now: &Moment,
        ) -> Result<(), UserError> {
            let Some(proposal) = self.proposals.get_mut(id) else {
                return Err(UserError::Missing);
            };
            if *now > proposal.end {
                return Err(UserError::Ended);
            }
            if proposal.votes.contains_key(user) {
                return Err(UserError::Voted);
            }
            let mut weight = delegated(&self.delegations, *user);
            if weight == Wei(0) {
                return Err(UserError::Stake);
            }
            crate::staking::extend(&mut self.delegations, *user, proposal.end);
            if let Some(account) = self.accounts.get_mut(user) {
                if account.locked_until.is_some_and(|until| *now < until) {
                    weight = weight.boosted();
                } else {
                    account.locked_until = None;
                }
            }
            proposal.votes.insert(*user, Vote { weight, choice });
            Ok(())
        }
    }
}
mod staking {
    use super::{
        Address,
        governance::{Delegation, Delegations},
        l1_map::L1Map,
        time::Moment,
    };

    #[inline(never)]
    pub fn extend(d: &mut Delegations, user: Address, until: Moment) {
        if let Some(rows) = d.0.get_mut(&user) {
            let it = rows.values_mut();
            it.for_each(|r| {
                r.locked_until = r.locked_until.max(until);
            });
        }
    }
}
