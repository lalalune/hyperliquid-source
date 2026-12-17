//! Independent Rust probes for three complete node #115 staking functions.
//!
//! - `validate_profile`        0x469b540..0x469b725 (485 B)
//! - `saturating_stake_sum`    0x4351de0..0x4351f56 (374 B)
//! - `drain_withdrawals`       0x3c3b790..0x3c3b8d5 (325 B)
//!
//! Functions marked "contract" only fix a callee's ABI. Their bodies are opaque
//! and earn no credit. See README.md for the binary evidence behind each type.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;
use std::net::Ipv4Addr;

// The node releases memory through the sized jemalloc entry point.
unsafe extern "C" {
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { mallocx(layout.size(), 0) }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { sdallocx(ptr, layout.size(), 0) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub type Address = [u8; 20];

// --- hybrid map ------------------------------------------------------------

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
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
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Large(rows) => tree_step(rows),
        }
    }
}

/// Contract: the B-tree cursor step called at 0x4351f13.
#[inline(never)]
fn tree_step<'a, K, V>(rows: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    rows.next()
}

pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(rows) => rows.next(),
        }
    }
}

impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
            Self::Large(rows) => IntoIter::Large(rows.into_iter()),
        }
    }
}

impl<K, V> L1Map<K, V> {
    /// Contract: 0x3cec4e0 keeps keys below `at` in place and returns the rest.
    #[inline(never)]
    pub fn split_off(&mut self, at: &K) -> Self {
        black_box((self, at));
        black_box(Self::Small(VecDeque::new()))
    }
}

// --- 0x469b540 -------------------------------------------------------------

#[repr(C)]
pub struct Profile {
    name: String,
    description: String,
    commission_bps: u64,
    node_ip: Ipv4Addr,
    signer: Address,
    flags: [u8; 4],
}

#[repr(C, u16)]
pub enum Validated {
    Other(u8) = 0,
    IpNotGlobal = 0x12f,
    NameLength = 0x130,
    DescriptionLength = 0x131,
    Commission = 0x132,
    Ok(Profile) = 0x1a2,
}

#[inline]
fn is_global(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || (o[0] == 192 && o[1] == 0 && o[2] == 0 && o[3] != 9 && o[3] != 10)
        || ip.is_documentation()
        || ip.is_broadcast())
}

#[unsafe(no_mangle)]
pub fn validate_profile(
    profile: Profile,
    allow_private_ip: bool,
    previous_bps: Option<u64>,
) -> Validated {
    if !(allow_private_ip | is_global(profile.node_ip)) {
        return Validated::IpNotGlobal;
    }
    if profile.name.len() == 0 || profile.name.len() > 50 {
        return Validated::NameLength;
    }
    if profile.description.len() == 0 || profile.description.len() > 1_000 {
        return Validated::DescriptionLength;
    }
    if profile.commission_bps > 10_000 {
        return Validated::Commission;
    }
    if profile.commission_bps > previous_bps.unwrap_or(10_000) && profile.commission_bps > 100 {
        return Validated::Commission;
    }
    Validated::Ok(profile)
}

// --- 0x4351de0 -------------------------------------------------------------

#[unsafe(no_mangle)]
pub fn saturating_stake_sum(rows: Iter<'_, Address, u64>) -> u64 {
    let mut total = 0u64;
    for stake in rows.map(|(_, stake)| stake).map(|stake| *stake) {
        let (sum, carry) = total.overflowing_add(stake);
        total = if carry { total.saturating_add(stake) } else { sum };
    }
    total
}

// --- 0x3c3b790 -------------------------------------------------------------

/// Three-word consensus time: signed major, unsigned seconds, unsigned nanos.
#[repr(C)]
pub struct Time(i32, u32, u32);

pub struct Withdrawal {
    wei: u64,
    user: Address,
}

#[repr(C)]
pub struct CStaking {
    prefix: [u64; 0x45],
    balances: [u64; 4],
    queue: L1Map<Time, Vec<Withdrawal>>,
    pending: [u64; 4],
}

/// Contract: collector 0x3d70460 over the pending-summary updates.
pub struct Matured(Vec<Withdrawal>);

impl FromIterator<Withdrawal> for Matured {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = Withdrawal>>(rows: I) -> Self {
        black_box(rows);
        black_box(Self(Vec::new()))
    }
}

/// Contract: collector 0x3d5dfb0 over the balance debits.
pub struct Paid(Vec<Withdrawal>);

impl FromIterator<Withdrawal> for Paid {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = Withdrawal>>(rows: I) -> Self {
        black_box(rows);
        black_box(Self(Vec::new()))
    }
}

fn release_pending(pending: &mut [u64; 4], row: Withdrawal) -> Withdrawal {
    black_box(pending);
    row
}

fn debit_balance(balances: &mut [u64; 4], row: Withdrawal) -> Option<Withdrawal> {
    black_box(balances);
    black_box(Some(row))
}

#[unsafe(no_mangle)]
pub fn drain_withdrawals(state: &mut CStaking, now: &Time) -> Paid {
    let later = state.queue.split_off(now);
    let due = std::mem::replace(&mut state.queue, later);
    let rows = due
        .into_iter()
        .flat_map(|(_, rows)| rows)
        .map(|row| release_pending(&mut state.pending, row));
    let matured: Matured = rows.collect();
    matured
        .0
        .into_iter()
        .filter_map(|row| debit_balance(&mut state.balances, row))
        .collect()
}

/// Second user of each generic callee, so none is folded into its only caller.
#[unsafe(no_mangle)]
pub fn keep(rows: &mut btree_map::Iter<'static, Address, u64>) -> bool {
    tree_step(rows).is_some() && tree_step(rows).is_some()
}
