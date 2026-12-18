// SPDX-License-Identifier: MIT
// Based on staking identity batches 13 and 25. The reserve users retain generic layout parameters.
#![allow(dead_code)]

use bridge::{Address, l1_map, wei};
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
        ) -> L1Map<Address, Option<Wei>> {
            let it = stakes.iter().map(|(u, s)| (*u, s.wei)).map(|(user, wei)| {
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
            it.collect()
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

#[unsafe(no_mangle)]
pub fn other(v: &mut Vec<u64>, n: usize) {
    v.reserve(n)
}

#[unsafe(no_mangle)]
pub fn other2(v: &mut Vec<[u8; 3]>, n: usize) {
    v.reserve(n)
}
