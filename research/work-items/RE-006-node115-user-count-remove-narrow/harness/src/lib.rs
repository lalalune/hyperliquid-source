//! RE-006 (issue 3915), partial model of node 115 0x23f6680 / 0x23f6a30: per-user
//! counter decrement on order removal plus insertion of the order key into a per-user set.
//! Build devices (not claims about the node source): the Stats value type and Default,
//! the exd exerciser, the Side trait, the Book padding, inline on OccupiedEntry::remove_entry
//! in the local l1_map copy.
#![allow(dead_code)]
#[cfg(not(test))]
mod allocator {
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jem;
    #[global_allocator]
    static ALLOC: Jem = Jem;
    // Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
    fn flags(l: Layout) -> i32 {
        if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        }
    }
    // SAFETY: static archive only. Requires the matching prefixed jemalloc
    // ABI at final link. Tests use the platform allocator instead.
    unsafe impl GlobalAlloc for Jem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if flags(layout) == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), flags(layout))
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}

}
use indexmap::IndexMap;
pub mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher, RandomState};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct User(pub [u8; 20]);
impl Hash for User {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    A(u64),
    B(u64),
    C(u64),
    D(u64),
}

pub struct Stats {
    pub a: [u64; 4],
    pub n: u64,
    pub b: u64,
    pub c: u64,
    pub d: u32,
    pub e: u8,
    pub f: u8,
}
impl Default for Stats {
    fn default() -> Self {
        Stats { a: [0; 4], n: 0, b: 0, c: 0xf6401a, d: 0, e: 0, f: 2 }
    }
}

#[repr(C)]
pub struct Book {
    pub pad0: [u8; 0x968],
    pub counts: IndexMap<User, Stats, RandomState>,
    pub pad1: [u8; 0x9f8 - 0x9b0],
    pub removed: L1Map<User, BTreeSet<Key>>,
    pub pad2: [u8; 0xa38 - 0xa18],
    pub trig_users: L1Map<User, u64>,
    pub pad3: [u8; 0x10],
    pub trig: u64,
}

pub trait Side {
    fn key(oid: u64) -> Key;
}
pub struct Bid;
pub struct Ask;
impl Side for Bid {
    fn key(oid: u64) -> Key { Key::A(oid) }
}
impl Side for Ask {
    fn key(oid: u64) -> Key { Key::B(oid) }
}

impl Book {
    #[inline(never)]
    pub fn on_remove<S: Side>(&mut self, user: User, oid: u64, kind: u64) {
        let c = self.counts.entry(user).or_default();
        if c.n > 0 {
            c.n -= 1;
        }
        if kind == 10 {
            if self.trig > 0 {
                self.trig -= 1;
            }
            if let Entry::Occupied(mut e) = self.trig_users.entry(user) {
                let n = e.get().saturating_sub(1);
                if n == 0 {
                    e.remove_entry();
                } else {
                    *e.get_mut() = n;
                }
            }
        }
        self.removed.entry(user).or_default().insert(S::key(oid));
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn root_bid(b: &mut Book, u: &User, oid: u64, k: u64) {
    b.on_remove::<Bid>(*u, oid, k);
    b.on_remove::<Bid>(*u, oid ^ 1, k);
}
#[unsafe(no_mangle)]
pub extern "C" fn root_ask(b: &mut Book, u: &User, oid: u64, k: u64) {
    b.on_remove::<Ask>(*u, oid, k);
    b.on_remove::<Ask>(*u, oid ^ 1, k);
}

#[inline(never)]
pub fn exd(m: &mut IndexMap<User, Stats, RandomState>, k: User) {
    std::hint::black_box(m.get_index_of(&k));
    drop(std::hint::black_box(m.swap_remove_full(&k)));
    std::hint::black_box(m.insert(k, Stats::default()));
    std::hint::black_box(m.entry(k).or_default());
    let mut k2 = k; k2.0[0] ^= 1;
    std::hint::black_box(m.entry(k2).or_default());
    k2.0[1] ^= 1;
    std::hint::black_box(m.entry(k2).or_default());
}
#[unsafe(no_mangle)]
pub extern "C" fn root_ex(b: &mut Book, u: &User) {
    exd(&mut b.counts, *u);
}
