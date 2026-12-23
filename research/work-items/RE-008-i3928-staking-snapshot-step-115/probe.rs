#![allow(dead_code)]
//! Independent Rust for the node #115 staking snapshot step at 0x36cab90.
//! Names are ours. The map types live in the crate ty (ty.rs), as the
//! node L1Map lives outside the staking crate. L1Map::insert (0x3cdad90)
//! and L1Map::pop_first (0x3ceb2f0) are opaque ABI contracts.

use std::num::NonZeroU64;
use std::sync::LazyLock;

use ty::*;

pub mod jem {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
        fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
        fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
    }
    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }
    pub struct Jem;
    unsafe impl GlobalAlloc for Jem {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l.align(), l.size());
            unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
        }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
        #[inline]
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            let f = flags(l.align(), n);
            unsafe { if f == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, f) } }
        }
    }
    #[global_allocator]
    static A: Jem = Jem;
}
/// Stand-in for the node argument-summary LazyLock (0x64f01c0, initializer 0x1568de0).
/// #115 forces it here and drops the value.
static ARGUMENTS: LazyLock<String> = LazyLock::new(|| std::env::args().collect());

#[inline]
fn cached_arguments() -> &'static str { &ARGUMENTS }

#[repr(C)]
pub struct Snapshots {
    by_epoch: L1Map<u64, Snapshot>,
    live: Snapshot,
    period: NonZeroU64,
    active: u64,
    next: u64,
}

#[unsafe(no_mangle)]
pub fn maybe_snapshot(this: &mut Snapshots, force: u8, now: &NaiveDateTime, round: u64) -> bool {
    if this.next > round {
        return false;
    }
    let period = this.period;
    let last = (this.live.time.timestamp().max(0) as u64) / period;
    let cur = (now.timestamp().max(0) as u64) / period;
    let take = this.active == 0 && ((force != 0) | (this.live.validators.len() == 3));
    if cur <= last && !take {
        return false;
    }
    let validators = this.live.validators.clone();
    let snapshot = Snapshot { validators, time: this.live.time };
    drop(this.by_epoch.insert(round, snapshot));
    if take {
        this.active = this.next;
    }
    this.next = round.saturating_add(1);
    this.live.time = *now;
    let _ = cached_arguments();
    while this.by_epoch.len() > 1000 {
        match this.by_epoch.first_key() {
            Some(&key) if key < this.active => drop(this.by_epoch.pop_first()),
            _ => break,
        }
    }
    true
}

/// Second users of the inner B-tree IntoIter, so dying_next stays out of line
/// (as 0x3905690 is in #115) and the slice drop 0x452bde0 is not inlined.
#[unsafe(no_mangle)]
pub fn keep_iter(m: std::collections::BTreeMap<[u8; 32], ()>) -> usize { m.into_iter().count() }
#[unsafe(no_mangle)]
pub fn keep_iter2(m: std::collections::BTreeMap<[u8; 32], ()>) -> Option<[u8; 32]> { m.into_iter().map(|r| r.0).last() }
