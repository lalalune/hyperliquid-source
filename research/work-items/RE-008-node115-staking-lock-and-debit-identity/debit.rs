// SPDX-License-Identifier: MIT
// 0x3d5dfb0. The `pads` module is not a node claim. It only makes the ring code large
// enough to stay in its own codegen unit.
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
pub mod queue {
    use super::{Address, l1_map::L1Map, wei::Wei};
    pub struct Withdrawal {
        pub wei: Wei,
        pub user: Address,
    }
    #[repr(C)]
    pub struct Account {
        pub balance: Wei,
        pub other: [u64; 2],
    }
    #[unsafe(no_mangle)]
    pub fn look(m: &L1Map<Address, Account>, k: &Address) -> bool {
        m.contains_key(k)
    }
    #[unsafe(no_mangle)]
    pub fn settle(
        rows: Vec<Withdrawal>,
        accounts: &mut L1Map<Address, Account>,
    ) -> Vec<Withdrawal> {
        (rows
            .into_iter()
            .filter_map(|row| {
                let a = accounts.get_mut(&row.user)?;
                a.balance = Wei(a.balance.0.checked_sub(row.wei.0)?);
                Some(row)
            })
            .collect())
    }
}
pub mod pads {
    use std::collections::VecDeque;
    use std::hint::black_box;
    macro_rules! p { ($($n:ident $k:ty),*) => { $(#[unsafe(no_mangle)] pub fn $n(v:&mut VecDeque<($k,u64)>, k:&$k)->usize { let r=v.binary_search_by(|x| x.0.cmp(k)); v.make_contiguous(); v.rotate_left(3); v.insert(1,black_box((*k,2))); v.remove(2); match r {Ok(i)|Err(i)=>i} })* } }
    p!(q0 [u8;3],q1 [u8;4],q2 [u8;5],q3 [u8;6],q4 [u8;7],q5 [u8;8],q6 [u8;9],q7 [u8;10],q8 [u8;11],q9 [u8;12],q10 [u8;13],q11 [u8;14],q12 [u8;15],q13 [u8;16],q14 [u8;17],q15 [u8;18],q16 [u8;19],q17 [u8;20],q18 [u8;21],q19 [u8;22]);
}
