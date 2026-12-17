//! Storage layout and callee boundaries for the node #115 step at 0x44d7f10.
//! The logic is bridge::finalize_set. Nothing here is executed.
#![allow(dead_code)]
use bridge::finalize_set::*;
use std::panic::Location;
use std::sync::LazyLock;

/// Release boundary of the target's allocator. Sizes reach it unchanged.
struct Native;
unsafe extern "C" {
    fn sdallocx(at: *mut u8, size: usize, flags: i32);
    fn mallocx(size: usize, flags: i32) -> *mut u8;
}
unsafe impl std::alloc::GlobalAlloc for Native {
    #[inline]
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        unsafe { mallocx(l.size(), flags(l)) }
    }
    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, l: std::alloc::Layout) {
        unsafe { sdallocx(at, l.size(), flags(l)) }
    }
}
#[inline]
fn flags(l: std::alloc::Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}
#[global_allocator]
static NATIVE: Native = Native;

/// The 24-byte map. 0x392b930 compares it and 0x3934540 releases it.
pub struct Members([u64; 3]);
impl PartialEq for Members {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        calls::same(self, other)
    }
}
impl Drop for Members {
    #[inline(always)]
    fn drop(&mut self) {
        calls::release(self)
    }
}
type Set = EpochSet<Members>;
type Table = [u64; 7];
#[repr(C)]
pub struct Owner {
    head: [u64; 30],
    signatures: Table,
    votes: Table,
}
#[repr(C)]
pub struct History {
    head: [u64; 11],
    epoch: u64,
}
pub enum Voter {
    Other([u8; 32]),
    Validator([u8; 32]),
}
/// Only the tag width, the 418 niche, size and alignment are constrained.
#[repr(u16)]
pub enum Failure {
    Payload([u128; 6]) = 0,
    SetMismatch = 0x37,
    Last = 417,
}
type Place = &'static Location<'static>;

unsafe extern "Rust" {
    safe fn validator(h: &History, signer: &[u8; 20], epoch: u64) -> Result<[u8; 32], Failure>;
    safe fn check(set: &Set) -> Result<(), Failure>;
    safe fn recorded(h: &History, epoch: u64) -> Result<Set, Failure>;
    safe fn initial() -> [u64; 3];
}
static FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| initial());

/// Each native callee stays a separately relocatable direct call.
pub mod calls {
    use super::*;
    macro_rules! op {
        ($name:ident, $out:ty, $($arg:ident: $ty:ty),+) => {
            #[inline(never)]
            pub fn $name($($arg: $ty),+) -> $out {
                unsafe extern "Rust" {
                    #[link_name = concat!("external_", stringify!($name))]
                    safe fn external($($arg: $ty),+) -> $out;
                }
                external($($arg),+)
            }
        };
    }
    op!(same, bool, a: &Members, b: &Members);
    op!(release, (), m: &mut Members);
    op!(vote, Option<u64>, v: &mut Table, e: u64, w: &Voter, s: &History, n: u64);
    op!(signatures, Vec<u64>, v: &mut Table, e: u64, n: usize, o: Option<usize>, at: Place);
}

impl SetFinalizationStore for Owner {
    type History = History;
    type Members = Members;
    type Error = Failure;
    #[inline(always)]
    fn active_epoch(history: &History) -> u64 {
        history.epoch
    }
    #[inline(always)]
    fn validator(history: &History, signer: &[u8; 20], epoch: u64) -> Result<[u8; 32], Failure> {
        validator(history, signer, epoch)
    }
    #[inline(always)]
    fn check(set: &Set) -> Result<(), Failure> {
        check(set)
    }
    #[inline(always)]
    fn recorded_set(history: &History, epoch: u64) -> Result<Set, Failure> {
        recorded(history, epoch)
    }
    #[inline(always)]
    fn set_mismatch() -> Failure {
        Failure::SetMismatch
    }
    #[inline(always)]
    fn vote(&mut self, epoch: u64, v: [u8; 32], history: &History) -> Option<u64> {
        calls::vote(&mut self.votes, epoch, &Voter::Validator(v), history, 1)
    }
    #[inline(always)]
    fn activate(history: &mut History, epoch: u64) {
        LazyLock::force(&FLAG);
        history.epoch = epoch;
    }
    #[inline(always)]
    fn prune_signatures(&mut self, epoch: u64) {
        calls::signatures(&mut self.signatures, epoch, 1, None, Location::caller());
    }
}

/// Keeps the generic instance itself, without a wrapper around it.
#[no_mangle]
pub static STEP: fn(&mut Owner, SetFinalizationAction<Members>, &[u8; 20], &mut History) -> Result<(), Failure> =
    vote_finalized_validator_set::<Owner>;

/// Other callers keep the constant arguments in the callee interfaces.
pub mod dynamic {
    use super::*;
    #[no_mangle]
    pub fn dynamic_signatures(v: &mut Table, e: u64, n: usize, o: Option<usize>, at: Place) -> Vec<u64> {
        calls::signatures(v, e, n, o, at)
    }
    #[no_mangle]
    pub fn dynamic_vote(v: &mut Table, e: u64, w: &Voter, s: &History, n: u64) -> Option<u64> {
        calls::vote(v, e, w, s, n)
    }
}
