//! Independent Rust reconstruction of six staking functions in node #115:
//! - balance (0x3c3b8e0..0x3c3bbc9, 745 B)
//! - exempt_set (0x46f40b0..0x46f411d, 109 B)
//! - partition_point_moment (0x3d5c5d0..0x3d5c67a, 170 B, 0 relocs)
//! - dedup_address_pairs (0x3d99000..0x3d99138, 312 B, 0 relocs)
//! - checked_sum_stakes (0x434f110..0x434f28c, 380 B)
//! - checked_sum_epoch_stakes (0x434f290..0x434f40a, 378 B)
//!
//! All function, type, and field names are ours.

#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::num::NonZeroI32;
use std::sync::LazyLock;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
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
#[repr(C)]
pub struct TimeOfDay {
    secs: u32,
    nanos: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Moment {
    day: NonZeroI32,
    time: TimeOfDay,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    Local = 0,
    Sandbox = 1,
    Testnet = 2,
    Mainnet = 3,
}

pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
    use std::hint::black_box;

    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    #[inline(never)]
    fn tree_step<'a, K, V>(r: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
        r.next()
    }

    #[inline(never)]
    fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        black_box((rows, key));
        black_box(Ok(0))
    }

    pub enum Iter<'a, K, V> {
        Small(vec_deque::Iter<'a, (K, V)>),
        Large(btree_map::Iter<'a, K, V>),
    }

    impl<'a, K, V> Iterator for Iter<'a, K, V> {
        type Item = (&'a K, &'a V);
        #[inline]
        fn next(&mut self) -> Option<Self::Item> {
            match self {
                Self::Small(r) => r.next().map(|(k, v)| (k, v)),
                Self::Large(r) => tree_step(r),
            }
        }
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
        pub fn values(&self) -> impl Iterator<Item = &V> {
            self.iter().map(|(_, v)| v)
        }

        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(rows) => rows.get(search(rows, key).ok()?).map(|(_, v)| v),
                Self::Large(rows) => rows.get(key),
            }
        }
    }
}
use l1_map::L1Map;

#[repr(C)]
pub struct Account {
    wei: u64,
    locked_until: [u64; 2],
}

#[repr(C)]
pub struct Pending {
    wei: u64,
    count: u64,
}

#[repr(C)]
pub struct Staking {
    head: [u8; 0x228],
    balances: L1Map<Address, Account>,
    gap: [u8; 0x20],
    pending: L1Map<Address, Pending>,
}

/// 0x3c3b8e0..0x3c3bbc9 (745 B)
#[unsafe(no_mangle)]
pub fn balance(staking: &Staking, user: &Address) -> u64 {
    let total = staking.balances.get(user).map_or(0, |a| a.wei);
    let Some(pending) = staking.pending.get(user) else {
        return total;
    };
    total.saturating_sub(pending.wei)
}

unsafe extern "Rust" {
    fn foundation_validators(chain: Chain) -> &'static BTreeSet<Address>;
    safe fn initial_exempt() -> BTreeSet<Address>;
}

static EXEMPT_MAINNET: LazyLock<BTreeSet<Address>> = LazyLock::new(|| initial_exempt());

/// 0x46f40b0..0x46f411d (109 B)
#[unsafe(no_mangle)]
pub fn exempt_set(chain: Chain) -> &'static BTreeSet<Address> {
    if chain == Chain::Mainnet {
        &EXEMPT_MAINNET
    } else {
        unsafe { foundation_validators(chain) }
    }
}

#[repr(C)]
pub struct TimedEntry {
    moment: Moment,
    rest: [u32; 7],
}

/// 0x3d5c5d0..0x3d5c67a (170 B, 0 relocations)
#[unsafe(no_mangle)]
pub fn partition_point_moment(slice: &[TimedEntry], key: &Moment) -> usize {
    slice.partition_point(|e| e.moment < *key)
}

#[repr(C)]
pub struct AddrPair {
    addr: Address,
    val: u64,
}

/// Instantiates Vec::<AddrPair>::dedup_by (0x3d99000..0x3d99138, 312 B, 0 relocations).
#[unsafe(no_mangle)]
pub fn trigger_dedup_address_pairs(vec: &mut Vec<AddrPair>) {
    vec.dedup_by(|a, b| {
        if a.addr == b.addr {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    });
}

#[repr(C)]
pub struct StakeVal {
    a: u64,
    b: u64,
}

#[inline(never)]
fn checked_sum_stakes_impl<I: Iterator<Item = u64>>(iter: I) -> Option<u64> {
    let mut sum = 0u64;
    for x in iter {
        sum = sum.checked_add(x)?;
    }
    Some(sum)
}

/// Instantiates checked_sum_stakes_impl (0x434f110..0x434f28c, 380 B).
#[unsafe(no_mangle)]
pub fn trigger_checked_sum_stakes(m: &L1Map<Address, StakeVal>) -> Option<u64> {
    checked_sum_stakes_impl(m.values().map(|v| v.b))
}

#[repr(C)]
pub struct EpochStake {
    wei: u64,
    min_wei: u64,
    epoch: u64,
}

#[inline(never)]
fn checked_sum_epoch_impl<I: Iterator<Item = u64>>(iter: I) -> Option<u64> {
    let mut sum = 0u64;
    for x in iter {
        sum = sum.checked_add(x)?;
    }
    Some(sum)
}

/// Instantiates checked_sum_epoch_impl (0x434f290..0x434f40a, 378 B).
#[unsafe(no_mangle)]
pub fn trigger_checked_sum_epoch_stakes(m: &L1Map<Address, EpochStake>, epoch: u64) -> Option<u64> {
    checked_sum_epoch_impl(
        m.iter()
            .map(move |(_, row)| if epoch == row.epoch { row.min_wei } else { row.wei }),
    )
}
