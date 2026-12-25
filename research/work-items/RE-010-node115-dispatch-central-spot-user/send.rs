//! RE-010 #3924: central SpotUser membership handler at 0x2ceb570 (901 B).
//!
//! Independently authored Rust reconstruction matching the complete #115 FDE
//! 0x2ceb570..0x2ceb8f5 outside its 6 declared relocation fields. Compared to the
//! timed/recording copies (0x59da050 / 0x59d9db0, 657 B), the central copy
//! promotes `&bool` to a register argument via internal-linkage ArgumentPromotion
//! and inlines `BTreeSet::insert` down to `VacantEntry::insert_entry` under the
//! jemalloc global allocator shim. Type and function names are inferred models.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box as b;

#[cfg(not(no_jemalloc))]
mod je {
    use std::alloc::{GlobalAlloc, Layout};
    use std::ffi::{c_int, c_void};

    extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut c_void;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: c_int) -> *mut c_void;
        #[link_name = "_rjem_calloc"]
        fn calloc(n: usize, size: usize) -> *mut c_void;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
        #[link_name = "_rjem_realloc"]
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        #[link_name = "_rjem_rallocx"]
        fn rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    }

    const ALIGNOF_MAX_ALIGN_T: usize = 16;

    fn layout_to_flags(align: usize, size: usize) -> c_int {
        if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
            0
        } else {
            align.trailing_zeros() as c_int
        }
    }

    pub struct Jemalloc;

    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                malloc(layout.size())
            } else {
                mallocx(layout.size(), flags)
            };
            ptr as *mut u8
        }

        #[inline]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                calloc(1, layout.size())
            } else {
                mallocx(layout.size(), flags | 0x40)
            };
            ptr as *mut u8
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr.is_null() || layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            sdallocx(ptr as *mut c_void, layout.size(), flags)
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if layout.size() == 0 || new_size == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), new_size);
            let ptr = if flags == 0 {
                realloc(ptr as *mut c_void, new_size)
            } else {
                rallocx(ptr as *mut c_void, new_size, flags)
            };
            ptr as *mut u8
        }
    }
}

#[cfg(not(no_jemalloc))]
#[global_allocator]
static GLOBAL: je::Jemalloc = je::Jemalloc;

type User = [u8; 20];
type Record = [u64; 23];

#[repr(u16)]
enum Error {
    Other([u128; 6]),
    Blocked = 0x1c,
    Disabled = 0x108,
    Duplicate = 0x147,
    Unknown = 0x148,
    Last = 0x1a1,
}

#[repr(u8)]
enum Resp {
    Wide([u128; 7]),
    Done = 14,
}

type Reply = Result<Resp, Error>;

enum Map {
    Ring(VecDeque<(User, Record)>),
    Tree(BTreeMap<User, Record>),
}

#[repr(C)]
struct State {
    p0: [u8; 0x648],
    members: BTreeSet<User>,
    p1: [u8; 0xa18 - 0x648 - 24],
    rows: Map,
    p2: [u8; 0x42ac - 0xa18 - 32],
    disabled: bool,
}

#[inline(never)]
fn lookup(r: &VecDeque<(User, Record)>, key: &User) -> Result<usize, usize> {
    b((r, key));
    b(Err(0))
}

fn blocked(s: &State, user: User) -> bool {
    match &s.rows {
        Map::Tree(t) => t.get(&user).is_some(),
        Map::Ring(r) => lookup(r, &user).is_ok(),
    }
}

#[inline(never)]
fn remove(t: &mut BTreeSet<User>, user: &User) {
    b((t, user));
}

#[inline(never)]
fn send(mode: &bool, caller: User, s: &mut State) -> Reply {
    if blocked(s, caller) {
        return Err(Error::Blocked);
    }
    if s.disabled {
        return Err(Error::Disabled);
    }
    apply(mode, caller, s)?;
    Ok(Resp::Done)
}

fn apply(mode: &bool, caller: User, s: &mut State) -> Result<(), Error> {
    let key = caller;
    let present = s.members.contains(&key);
    let on = if cfg!(inverted) { !*mode } else { *mode };
    if on {
        if present {
            return Err(Error::Duplicate);
        }
        s.members.insert(caller);
    } else {
        if !present {
            return Err(Error::Unknown);
        }
        remove(&mut s.members, &key);
    }
    Ok(())
}

fn main() {
    let mut st: State = unsafe { std::mem::zeroed() };
    let m1 = b(false);
    let r1 = send(&m1, b([0u8; 20]), b(&mut st));
    b(&r1);
    let m2 = b(true);
    let r2 = send(&m2, b([1u8; 20]), b(&mut st));
    b(&r2);
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, members) == 0x648);
    assert!(at!(State, rows) == 0xa18);
    assert!(at!(State, disabled) == 0x42ac);
    assert!(size_of::<Record>() == 184 && size_of::<Reply>() == 128);
};
