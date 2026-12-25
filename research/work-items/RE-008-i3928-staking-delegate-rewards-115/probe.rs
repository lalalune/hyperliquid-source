//! CStaking::delegate_rewards of node #115, 0x3c37ae0..0x3c38360. See README.md.
#![allow(dead_code, improper_ctypes)]
use base::L1Map;
use base::l1_map::Entry;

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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time { day: std::num::NonZeroI32, seconds: u32, nanos: u32 }

#[repr(C)]
pub struct CodeLine { file: &'static str, line: u32 }

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Wei(u64);
impl Wei {
    #[inline]
    fn plus(self, rhs: Wei) -> Wei {
        match self.0.checked_add(rhs.0) {
            Some(x) => Wei(x),
            None => {
                unsafe { report(0, &CodeLine { file: "l1/src/qtys/mod.rs", line: 835 }) };
                Wei(self.0.saturating_add(rhs.0))
            }
        }
    }
}
impl std::ops::AddAssign for Wei {
    #[inline]
    fn add_assign(&mut self, rhs: Wei) { *self = self.plus(rhs); }
}

#[repr(u16)]
pub enum Error {
    Wide([u128; 6]) = 0,
    Ledger = 0x10b,
    Last = 0x1a1,
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) { unsafe { release_error(self) } }
}

pub struct Request {
    chain: u8,
    user: Address,
    validator: Address,
    amount: Wei,
    now: Time,
    mode: Mode,
}
#[repr(u64)]
pub enum Mode { Undelegate(u64), Unchecked(u64), Delegate(bool) }

pub struct CStaking { a: [u64; 97] }

unsafe extern "Rust" {
    fn report(severity: u8, at: &CodeLine);
    fn release_error(e: &mut Error);
    fn ledger(state: &mut CStaking, request: Request) -> Result<(), Error>;
}

#[repr(C)]
pub struct Context { a: [u64; 12], now: Time }

pub struct Row { amount: Wei, user: Address, validator: Address, flag: bool }

/// Kept as a function: node #115 re-masks the flag as a bool argument would.
fn totals_entry(t: &mut L1Map<(Address, bool), Wei>, u: Address, f: bool) -> Entry<'_, (Address, bool), Wei> { t.entry((u, f)) }
impl CStaking {
    #[unsafe(no_mangle)]
    pub fn delegate_rewards(&mut self, chain: u8, ctx: &Context, rows: Vec<Row>) -> L1Map<(Address, bool), Wei> {
        let now = ctx.now;
        let mut totals = L1Map::default();
        for Row { amount, user, validator, flag } in rows {
            *totals_entry(&mut totals, user, flag).or_default() += amount;
            if let Err(_e) = unsafe { ledger(self, Request { chain, user, validator, amount, now, mode: Mode::Delegate(true) }) } {}
        }
        totals
    }
}
/// Second caller, so the ring search stays out of line. A build device, not a finding.
pub mod users {
    use super::*;
    use std::collections::VecDeque;
    type K = (Address, bool);
    #[inline(never)]
    pub fn find(t: &VecDeque<(K, Wei)>, k: &K) -> Result<usize, usize> { t.binary_search_by(|(x, _)| x.cmp(k)) }
}
