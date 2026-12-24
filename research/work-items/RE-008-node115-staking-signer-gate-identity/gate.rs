// SPDX-License-Identifier: MIT
// 0x3c3b2b0: may this signer act for a validator? Names are ours.
#![allow(dead_code, improper_ctypes)]
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet};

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

/// Scaffolding: functions that only make a module's codegen unit large.
macro_rules! weight {
    ($($name:ident)*) => { $(
        #[unsafe(no_mangle)]
        pub fn $name(mut x: u64) -> u64 {
            use std::hint::black_box as b;
            macro_rules! ten { () => {
                x = b(x ^ 1); x = b(x ^ 2); x = b(x ^ 3); x = b(x ^ 4); x = b(x ^ 5);
                x = b(x ^ 6); x = b(x ^ 7); x = b(x ^ 8); x = b(x ^ 9); x = b(x ^ 10);
            } }
            ten!(); ten!(); ten!(); ten!();
            x
        }
    )* };
}

/// The node's map: a sorted ring while small, a B-tree once large.
pub mod l1_map {
    use std::collections::{BTreeMap, VecDeque};

    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    fn position<K: Ord, V>(rows: &VecDeque<(K, V)>, key: &K) -> Result<usize, usize> {
        rows.binary_search_by(|(k, _)| k.cmp(key))
    }

    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn get(&self, key: &K) -> Option<&V> {
            match self {
                Self::Small(rows) => match position(rows, key) {
                    Ok(at) => rows.get(at).map(|(_, value)| value),
                    Err(_) => None,
                },
                Self::Large(tree) => tree.get(key),
            }
        }
        // No `#[inline]`: the caller must import this from another unit.
        pub fn contains_key(&self, key: &K) -> bool {
            match self {
                Self::Small(rows) => position(rows, key).is_ok(),
                Self::Large(tree) => tree.contains_key(key),
            }
        }
    }
    weight!(map_0 map_1 map_2);
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

/// Stand-in for the node's status type: 0x70 bytes, 16-byte aligned, `u16` code first.
/// Only the code 0x95, the size, the alignment and "dropping it is a call" come from this function.
#[repr(u16)]
pub enum Status {
    Boxed(Box<dyn Fn()>) = 0x3d,
    Wide([u128; 6]) = 0x50,
    Rows(String, Vec<[u64; 2]>) = 0x5a,
    Bytes(Vec<u8>) = 0x77,
    UnknownValidator = 0x95,
    Texts(String, String) = 0xb1,
    Words(Vec<u64>, String) = 0xf0,
    Names(Vec<String>) = 0x160,
    Call(Box<dyn Fn(u8)>, String) = 0x16f,
    Lists(Vec<Vec<u8>>) = 0x17d,
    Shared(std::sync::Arc<u64>, String) = 0x188,
}

#[repr(C)]
pub struct Profile {
    unknown_00: [u64; 7],
    unknown_38: u32,
    signer: Address,
    unknown_50: u64,
}

pub type StakeRow = [u64; 9];

#[repr(C)]
pub struct StakeHistory {
    rows: l1_map::L1Map<u64, StakeRow>,
    anchor: u64,
}

#[repr(C)]
pub struct State {
    live: StakeRow,
    history: StakeHistory,
    unknown_70: [u64; 2],
    now: u64,
    unknown_88: [u64; 9],
    profiles: l1_map::L1Map<Address, Profile>,
    unknown_f0: [u64; 61],
    allowed_validators: BTreeSet<Address>,
    unknown_2f0: [u64; 13],
    unknown_358: u32,
    allow_all_validators: bool,
}

pub mod gate {
    use super::{Address, StakeHistory, StakeRow, State, Status, l1_map::L1Map};

    unsafe extern "Rust" {
        /// 0x4224b30: signers of the eligible validators, with their stake.
        fn eligible_signers(row: &StakeRow, flag: bool, state: &State) -> L1Map<Address, u64>;
        fn history_row_body(history: &StakeHistory, now: u64) -> Option<(&u64, &StakeRow)>;
    }

    /// Stand-in for 0x3be6f50, which its own packet rebuilds.
    #[inline(never)]
    fn history_row(history: &StakeHistory, now: u64) -> Option<(&u64, &StakeRow)> {
        unsafe { history_row_body(history, now.rotate_left(7)) }
    }

    impl State {
        #[inline]
        fn signer_of(&self, validator: &Address) -> Result<Address, Status> {
            let profile = self.profiles.get(validator).ok_or(Status::UnknownValidator)?;
            Ok(profile.signer)
        }
        fn stake_row(&self) -> &StakeRow {
            match history_row(&self.history, self.now) {
                Some((_, row)) => row,
                None => &self.live,
            }
        }
    }

    #[unsafe(no_mangle)]
    pub fn is_validator_signer(state: &State, flag: bool, signer: &Address) -> bool {
        if state.allow_all_validators {
            unsafe { eligible_signers(state.stake_row(), flag, state) }.contains_key(signer)
        } else {
            state
                .allowed_validators
                .iter()
                .any(|&validator| matches!(&state.signer_of(&validator), Ok(s) if s == signer))
        }
    }
    weight!(gate_0 gate_1 gate_2 gate_3 gate_4 gate_5 gate_6 gate_7 gate_8);
}

/// Scaffolding: other users, so that shared functions stay calls as in the node.
pub mod users {
    use super::{Address, BTreeMap, BTreeSet, Profile, Status, l1_map::L1Map};

    #[unsafe(no_mangle)]
    pub fn drop_status(status: Status) {
        drop(status)
    }
    #[unsafe(no_mangle)]
    pub fn has_profiles(rows: &L1Map<Address, Profile>, a: &Address, b: &Address) -> bool {
        rows.get(a).is_some() && rows.get(b).is_some()
    }
    #[unsafe(no_mangle)]
    pub fn has_signers(rows: &L1Map<Address, u64>, a: &Address, b: &Address) -> bool {
        rows.contains_key(a) && rows.contains_key(b)
    }
    #[unsafe(no_mangle)]
    pub fn drop_signers(rows: L1Map<Address, u64>, tree: BTreeMap<Address, u64>) {
        drop(rows);
        drop(tree)
    }
    #[unsafe(no_mangle)]
    pub fn sum(rows: &BTreeSet<Address>) -> u64 {
        rows.iter().map(|a| a.0[3] as u64).sum()
    }
    weight!(user_0 user_1 user_2);
}

/// Scaffolding: unrelated rings that keep the ring search in its own codegen unit.
pub mod rings {
    use std::collections::VecDeque;
    macro_rules! rings {
        ($($name:ident $n:literal),*) => { $(
            #[unsafe(no_mangle)]
            pub fn $name(rows: &mut VecDeque<([u8; $n], u32)>, key: &[u8; $n]) -> usize {
                rows.make_contiguous();
                rows.rotate_left(3);
                rows.binary_search_by(|row| row.0.cmp(key)).unwrap_or(9)
            }
        )* };
    }
    rings!(
        r0 3, r1 4, r2 5, r3 6, r4 7, r5 8, r6 9, r7 10, r8 11, r9 12, r10 13, r11 14, r12 15,
        r13 16, r14 17
    );
}
