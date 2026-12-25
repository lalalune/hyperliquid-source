// SPDX-License-Identifier: MIT
// Independent layout model of two validator snapshots and two address filters of node #115.
use bridge::L1Map;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l);
        if f == 0 { unsafe { _rjem_malloc(l.size()) } } else { unsafe { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { _rjem_sdallocx(p, l.size(), flags(l)) } }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

type Address = [u8; 20];

#[repr(C)]
pub struct Profile { before: [u8; 60], signer: Address, after: u64 }

/// The part of the staking state that starts 0xd0 bytes before `profiles`.
#[repr(C)]
pub struct Staking { profiles: L1Map<Address, Profile>, middle: [u8; 0x90], jailed: BTreeSet<Address> }

impl Staking {
    pub fn active_signers(&self) -> BTreeSet<Address> {
        let signers: BTreeSet<Address> = self.profiles.values().map(|p| p.signer).collect();
        without(signers, &self.jailed)
    }
}
pub fn without(set: BTreeSet<Address>, drop: &BTreeSet<Address>) -> BTreeSet<Address> {
    set.into_iter().filter(|a| !drop.contains(a)).collect()
}

#[cfg(high)]
mod at { pub const PROFILES: usize = 0x19c8; pub const STAKES: usize = 0x1be8; pub const FLAG: usize = 0x4998; }
#[cfg(not(high))]
mod at { pub const PROFILES: usize = 0xe58; pub const STAKES: usize = 0x1078; pub const FLAG: usize = 0x3e28; }

#[repr(C)]
pub struct State {
    head: [u64; 2],
    round: u64,
    a: [u8; at::PROFILES - 0x18],
    staking: Staking,
    b: [u8; at::STAKES - at::PROFILES - 0xc8],
    stakes: BTreeMap<Address, u64>,
    c: [u8; at::FLAG - at::STAKES - 0x18],
    flag: bool,
}
pub struct Snapshot { stakes: BTreeMap<Address, u64>, active: BTreeSet<Address>, round: u64, flag: bool }

#[unsafe(no_mangle)]
pub fn snapshot(state: &Box<State>) -> Snapshot {
    let stakes = state.stakes.clone();
    let active = state.staking.active_signers();
    Snapshot { stakes, active, round: state.round, flag: state.flag }
}

#[repr(C)]
pub struct Local { before: [u64; 4], address: Address }
impl Local { fn address(&self) -> &Address { &self.address } }

#[unsafe(no_mangle)]
pub fn peers(set: BTreeSet<Address>, local: &Local) -> Vec<Address> {
    set.into_iter().filter(|a| a != local.address()).collect()
}
// Second users keep the growth and sort helpers out of line, as in the node.
#[unsafe(no_mangle)]
pub fn reserve_words(v: &mut Vec<u64>, n: usize) { v.reserve(n) }
#[unsafe(no_mangle)]
pub fn reserve_triples(v: &mut Vec<[u8; 3]>, n: usize) { v.reserve(n) }
