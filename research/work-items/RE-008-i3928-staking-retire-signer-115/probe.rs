#![allow(dead_code)]
//! Independent Rust for the node #115 staking function 0x3c36ba0 (CStaking::retire_signer in
//! RE-008-i3928-register-validator-emulation-115). Names are ours. The map type lives in the
//! crate base (base/), as the node L1Map lives outside the staking crate. Only the offsets of
//! history (+0x48), jailed (+0x180) and retired (+0x1e8) and the row sizes are observed; the
//! padding arrays stand for fields this function does not touch. MIT.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use base::L1Map;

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


#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy)]
pub struct Retired {
    pub round: u64,
    pub owner: Address,
}

pub struct Row72(pub [u64; 9]);

#[repr(C)]
pub struct CStaking {
    a: [u64; 9],
    history: L1Map<u64, Row72>,
    b: [u64; 35],
    jailed: BTreeSet<Address>,
    c: [u64; 10],
    retired: L1Map<Address, Retired>,
}

impl CStaking {
    #[unsafe(no_mangle)]
    pub fn retire_signer(&mut self, owner: Address, signer: Address) {
        let round = self.history.last().map(|(k, _)| *k).unwrap_or(0);
        let _ = cached_arguments();
        self.jailed.insert(signer);
        self.retired.insert(signer, Retired { round, owner });
    }
}
