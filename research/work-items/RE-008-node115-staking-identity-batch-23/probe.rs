//! Independent Rust reconstruction of three staking functions in node #115:
//! - new_jail_vote_tracker (0x3c3a010..0x3c3a0a7, 151 B)
//! - register_time (0x3c3a0b0..0x3c3a285, 469 B)
//! - all_validators (0x3c3a290..0x3c3a3eb, 347 B)
//!
//! Field, type, and function names are ours.

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
use std::hint::black_box;
use std::num::NonZeroI32;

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
            Self::Small(rows) => rows.next().map(|(k, v)| (k, v)),
            Self::Large(rows) => rows.next(),
        }
    }
}

#[inline(never)]
fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
    black_box((rows, key));
    black_box(Ok(0))
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn new() -> Self {
        Self::Small(VecDeque::new())
    }
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows.get(search(rows, key).ok()?).map(|(_, v)| v),
            Self::Large(rows) => rows.get(key),
        }
    }
}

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
pub struct RegisterRow {
    moment: Moment,
    rest: [u32; 4],
}

pub mod error {
    use std::hint::black_box;
    #[repr(u16)]
    pub enum UserError {
        Wide([u128; 6]) = 0,
        NoProfile = 0x95,
        Last = 0x1a1,
    }
    impl Drop for UserError {
        #[inline]
        fn drop(&mut self) {
            drop_error(self)
        }
    }
    #[inline(never)]
    pub fn drop_error(error: &mut UserError) {
        black_box(error);
    }
}
use error::UserError;

#[repr(C)]
pub struct JailVoteTracker {
    name: String,
    votes: L1Map<Address, L1Map<Address, Moment>>,
}

#[repr(C)]
pub struct Staking {
    head: [u8; 0xd0],
    profiles: L1Map<Address, Profile>,
    middle: [u8; 0x198],
    register_times: L1Map<Address, RegisterRow>,
    gap: [u8; 0x30],
    extra_set: BTreeSet<Address>,
}

#[inline(never)]
fn collect_set<'a>(it: impl Iterator<Item = &'a Address>) -> BTreeSet<Address> {
    black_box(it);
    black_box(BTreeSet::new())
}

#[unsafe(no_mangle)]
pub fn new_jail_vote_tracker() -> JailVoteTracker {
    JailVoteTracker {
        votes: L1Map::new(),
        name: String::from("jail vote tracker"),
    }
}

#[unsafe(no_mangle)]
pub fn register_time(staking: &Staking, user: &Address) -> Result<Moment, UserError> {
    staking
        .register_times
        .get(user)
        .map(|row| row.moment)
        .ok_or(UserError::NoProfile)
}

#[unsafe(no_mangle)]
pub fn all_validators(staking: &Staking) -> BTreeSet<Address> {
    collect_set(
        staking
            .extra_set
            .iter()
            .chain(staking.profiles.iter().map(|(user, _)| user)),
    )
}
