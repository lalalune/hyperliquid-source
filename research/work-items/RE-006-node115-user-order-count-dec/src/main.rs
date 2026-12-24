//! Clean-room model of node #115 0x5913430, 0x5913680, 0x59138d0 and 0x5913b20 (MIT). Names are stand-ins.
//! Modules m0..m29 and the fill* functions are build devices, not node code: they give the crate enough
//! codegen units that L1Map::entry and BTreeSet::insert land in other units, as in #115 (see README).
#![allow(dead_code)]

use indexmap::map::IndexMap;
use node115_base::l1_map::{Entry, L1Map};
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind { A(u64), B(u64), C(u64), D(u64) }

#[derive(Clone, Debug, Default)]
#[repr(C)]
pub struct UserStats {
    pub a: [u64; 4],
    pub open: u64,
    pub f: u64,
    pub at: chrono::NaiveDateTime,
    pub x: bool,
    pub y: Option<bool>,
    pub z: bool,
}

#[repr(C)]
pub struct Tracker {
    pub users: IndexMap<Address, UserStats>,
    _p0: [u8; 0x90 - 0x48],
    pub by_user: L1Map<Address, BTreeSet<Kind>>,
    _p1: [u8; 0xd0 - 0xb0],
    pub open_count: L1Map<Address, u64>,
    _p2: [u8; 0x10],
    pub total: u64,
}

impl Tracker {
    #[inline(always)]
    fn note(&mut self, user: Address, value: u64, kind: u64, flag: fn(u64) -> Kind) {
        let s = self.users.entry(user).or_default();
        if s.open > 0 {
            s.open -= 1;
        }
        if kind == 10 {
            let counts = &mut self.open_count;
            if let Some(n) = self.total.checked_sub(1) {
                self.total = n;
            }
            // Tail expression: under edition 2021 the Entry temporary lives until the end of the outer `if`.
            if let Entry::Occupied(mut e) = counts.entry(user) {
                match e.get().checked_sub(1) {
                    None => {
                        e.remove_entry();
                    }
                    Some(0) => {
                        e.remove_entry();
                    }
                    Some(n) => *e.get_mut() = n,
                }
            }
        }
        self.by_user.entry(user).or_default().insert(flag(value));
    }
}

#[repr(C)]
pub struct Outer {
    _p0: [u8; 0x968],
    pub a: Tracker,
    _p1: [u8; 0x14d8 - 0x968 - 0x108],
    pub b: Tracker,
}

impl Outer {
    #[inline(never)]
    pub fn note_a1(&mut self, user: Address, value: u64, kind: u64) { self.a.note(user, value, kind, Kind::B) }
    #[inline(never)]
    pub fn note_a0(&mut self, user: Address, value: u64, kind: u64) { self.a.note(user, value, kind, Kind::A) }
    #[inline(never)]
    pub fn note_b1(&mut self, user: Address, value: u64, kind: u64) { self.b.note(user, value, kind, Kind::B) }
    #[inline(never)]
    pub fn note_b0(&mut self, user: Address, value: u64, kind: u64) { self.b.note(user, value, kind, Kind::A) }
}

pub mod company {
    use super::*;
    #[inline(never)]
    pub fn get<'a>(t: &'a Tracker, k: &Address) -> Option<&'a UserStats> { t.users.get(k) }
    #[inline(never)]
    pub fn has(t: &Tracker, k: &Address) -> bool { t.users.contains_key(k) }
    #[inline(never)]
    pub fn del(t: &mut Tracker, k: &Address) -> Option<UserStats> { t.users.swap_remove(k) }
    #[inline(never)]
    pub fn bins(m: &mut BTreeSet<Kind>, k: Kind, v: u64) -> bool { black_box(v); m.insert(k) }
    #[inline(never)]
    pub fn bins2(m: &mut BTreeSet<Kind>, k: Kind, v: u64) -> bool { black_box(v); m.insert(k) }
    #[inline(never)]
    pub fn ins(t: &mut Tracker, k: Address, v: UserStats) -> Option<UserStats> { t.users.insert(k, v) }
}

#[inline(never)]
pub fn fill0(x: &mut [u64; 8]) -> u64 { let mut a = 3; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
#[inline(never)]
pub fn fill1(x: &mut [u64; 8]) -> u64 { let mut a = 10; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
#[inline(never)]
pub fn fill2(x: &mut [u64; 8]) -> u64 { let mut a = 17; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
#[inline(never)]
pub fn fill3(x: &mut [u64; 8]) -> u64 { let mut a = 24; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
#[inline(never)]
pub fn fill4(x: &mut [u64; 8]) -> u64 { let mut a = 31; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
#[inline(never)]
pub fn fill5(x: &mut [u64; 8]) -> u64 { let mut a = 38; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
#[inline(never)]
pub fn fill6(x: &mut [u64; 8]) -> u64 { let mut a = 45; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
#[inline(never)]
pub fn fill7(x: &mut [u64; 8]) -> u64 { let mut a = 52; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
#[inline(never)]
pub fn fill8(x: &mut [u64; 8]) -> u64 { let mut a = 59; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
#[inline(never)]
pub fn fill9(x: &mut [u64; 8]) -> u64 { let mut a = 66; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
#[inline(never)]
pub fn fill10(x: &mut [u64; 8]) -> u64 { let mut a = 73; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
#[inline(never)]
pub fn fill11(x: &mut [u64; 8]) -> u64 { let mut a = 80; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
#[inline(never)]
pub fn fill12(x: &mut [u64; 8]) -> u64 { let mut a = 87; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
#[inline(never)]
pub fn fill13(x: &mut [u64; 8]) -> u64 { let mut a = 94; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
#[inline(never)]
pub fn fill14(x: &mut [u64; 8]) -> u64 { let mut a = 101; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
#[inline(never)]
pub fn fill15(x: &mut [u64; 8]) -> u64 { let mut a = 108; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
#[inline(never)]
pub fn fill16(x: &mut [u64; 8]) -> u64 { let mut a = 115; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
#[inline(never)]
pub fn fill17(x: &mut [u64; 8]) -> u64 { let mut a = 122; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
#[inline(never)]
pub fn fill18(x: &mut [u64; 8]) -> u64 { let mut a = 129; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
#[inline(never)]
pub fn fill19(x: &mut [u64; 8]) -> u64 { let mut a = 136; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
#[inline(never)]
pub fn fill20(x: &mut [u64; 8]) -> u64 { let mut a = 143; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
#[inline(never)]
pub fn fill21(x: &mut [u64; 8]) -> u64 { let mut a = 150; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
#[inline(never)]
pub fn fill22(x: &mut [u64; 8]) -> u64 { let mut a = 157; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
#[inline(never)]
pub fn fill23(x: &mut [u64; 8]) -> u64 { let mut a = 164; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
#[inline(never)]
pub fn fill24(x: &mut [u64; 8]) -> u64 { let mut a = 171; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
#[inline(never)]
pub fn fill25(x: &mut [u64; 8]) -> u64 { let mut a = 178; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
#[inline(never)]
pub fn fill26(x: &mut [u64; 8]) -> u64 { let mut a = 185; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
#[inline(never)]
pub fn fill27(x: &mut [u64; 8]) -> u64 { let mut a = 192; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
#[inline(never)]
pub fn fill28(x: &mut [u64; 8]) -> u64 { let mut a = 199; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
#[inline(never)]
pub fn fill29(x: &mut [u64; 8]) -> u64 { let mut a = 206; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
#[inline(never)]
pub fn fill30(x: &mut [u64; 8]) -> u64 { let mut a = 213; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
#[inline(never)]
pub fn fill31(x: &mut [u64; 8]) -> u64 { let mut a = 220; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
#[inline(never)]
pub fn fill32(x: &mut [u64; 8]) -> u64 { let mut a = 227; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
#[inline(never)]
pub fn fill33(x: &mut [u64; 8]) -> u64 { let mut a = 234; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
#[inline(never)]
pub fn fill34(x: &mut [u64; 8]) -> u64 { let mut a = 241; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
#[inline(never)]
pub fn fill35(x: &mut [u64; 8]) -> u64 { let mut a = 248; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
#[inline(never)]
pub fn fill36(x: &mut [u64; 8]) -> u64 { let mut a = 255; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
#[inline(never)]
pub fn fill37(x: &mut [u64; 8]) -> u64 { let mut a = 262; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
#[inline(never)]
pub fn fill38(x: &mut [u64; 8]) -> u64 { let mut a = 269; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
#[inline(never)]
pub fn fill39(x: &mut [u64; 8]) -> u64 { let mut a = 276; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }

pub mod m0 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 3; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 10; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 17; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 24; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 31; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 38; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 45; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 52; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
}
pub mod m1 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 103; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 110; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 117; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 124; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 131; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 138; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 145; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 152; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
}
pub mod m2 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 203; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 210; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 217; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 224; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 231; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 238; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 245; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 252; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
}
pub mod m3 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 303; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 310; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 317; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 324; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 331; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 338; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 345; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 352; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
}
pub mod m4 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 403; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 410; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 417; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 424; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 431; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 438; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 445; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 452; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
}
pub mod m5 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 503; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 510; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 517; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 524; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 531; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 538; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 545; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 552; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
}
pub mod m6 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 603; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(7); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 610; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 617; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 624; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 631; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 638; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 645; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 652; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
}
pub mod m7 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 703; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(8); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 710; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 717; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 724; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 731; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 738; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 745; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 752; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
}
pub mod m8 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 803; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(9); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 810; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 817; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 824; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 831; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 838; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 845; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 852; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
}
pub mod m9 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 903; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(10); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 910; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 917; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 924; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 931; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 938; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 945; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 952; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
}
pub mod m10 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1003; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(11); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1010; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1017; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1024; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1031; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1038; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1045; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1052; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
}
pub mod m11 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1103; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(12); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1110; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1117; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1124; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1131; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1138; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1145; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1152; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
}
pub mod m12 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1203; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(13); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1210; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1217; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1224; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1231; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1238; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1245; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1252; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
}
pub mod m13 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1303; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(14); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1310; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1317; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1324; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1331; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1338; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1345; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1352; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
}
pub mod m14 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1403; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(15); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1410; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1417; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1424; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1431; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1438; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1445; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1452; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
}
pub mod m15 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1503; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(16); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1510; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1517; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1524; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1531; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1538; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1545; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1552; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
}
pub mod m16 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1603; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(17); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1610; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1617; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1624; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1631; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1638; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1645; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1652; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
}
pub mod m17 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1703; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(18); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1710; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1717; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1724; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1731; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1738; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1745; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1752; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
}
pub mod m18 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1803; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(19); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1810; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1817; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1824; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1831; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1838; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1845; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1852; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
}
pub mod m19 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 1903; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(20); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 1910; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 1917; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 1924; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 1931; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 1938; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 1945; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 1952; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
}
pub mod m20 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2003; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(21); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2010; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2017; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2024; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2031; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2038; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2045; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2052; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
}
pub mod m21 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2103; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(22); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2110; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2117; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2124; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2131; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2138; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2145; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2152; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
}
pub mod m22 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2203; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(23); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2210; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2217; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2224; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2231; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2238; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2245; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2252; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
}
pub mod m23 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2303; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(24); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2310; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2317; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2324; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2331; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2338; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2345; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2352; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
}
pub mod m24 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2403; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(25); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2410; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2417; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2424; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2431; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2438; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2445; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2452; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
}
pub mod m25 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2503; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(26); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2510; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2517; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2524; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2531; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2538; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2545; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2552; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
}
pub mod m26 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2603; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(27); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2610; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2617; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2624; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2631; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2638; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2645; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2652; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
}
pub mod m27 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2703; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(28); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2710; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2717; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2724; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2731; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2738; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2745; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2752; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
}
pub mod m28 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2803; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(29); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2810; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2817; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2824; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2831; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2838; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2845; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2852; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
}
pub mod m29 {
    #[inline(never)]
    pub fn f0(x: &mut [u64; 8]) -> u64 { let mut a = 2903; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(30); a ^= *v; } a }
    #[inline(never)]
    pub fn f1(x: &mut [u64; 8]) -> u64 { let mut a = 2910; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(31); a ^= *v; } a }
    #[inline(never)]
    pub fn f2(x: &mut [u64; 8]) -> u64 { let mut a = 2917; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(1); a ^= *v; } a }
    #[inline(never)]
    pub fn f3(x: &mut [u64; 8]) -> u64 { let mut a = 2924; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(2); a ^= *v; } a }
    #[inline(never)]
    pub fn f4(x: &mut [u64; 8]) -> u64 { let mut a = 2931; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(3); a ^= *v; } a }
    #[inline(never)]
    pub fn f5(x: &mut [u64; 8]) -> u64 { let mut a = 2938; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(4); a ^= *v; } a }
    #[inline(never)]
    pub fn f6(x: &mut [u64; 8]) -> u64 { let mut a = 2945; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(5); a ^= *v; } a }
    #[inline(never)]
    pub fn f7(x: &mut [u64; 8]) -> u64 { let mut a = 2952; for v in x.iter_mut() { *v = v.wrapping_mul(a).rotate_left(6); a ^= *v; } a }
}

fn main() {
    black_box(BTreeSet::<Kind>::insert as fn(&mut BTreeSet<Kind>, Kind) -> bool);
    let o: &mut Outer = black_box(unsafe { &mut *(black_box(0usize) as *mut Outer) });
    let u = black_box(Address([0; 20]));
    let v = black_box(1u64);
    let k = black_box(10u64);
    match black_box(0u32) {
        0 => o.note_a1(u, v, k),
        1 => o.note_a0(u, v, k),
        2 => o.note_b1(u, v, k),
        3 => o.note_b0(u, v, k),
        4 => { black_box(company::get(&o.a, &u)); }
        5 => { black_box(company::has(&o.a, &u)); }
        6 => { black_box(company::del(&mut o.a, &u)); }
        8 => { black_box(company::bins(black_box(&mut BTreeSet::new()), Kind::D(5), 4)); }
        9 => { black_box(company::bins2(black_box(&mut BTreeSet::new()), Kind::D(5), 4)); }
        100 => { black_box(fill0(black_box(&mut [0; 8]))); }
        101 => { black_box(fill1(black_box(&mut [0; 8]))); }
        102 => { black_box(fill2(black_box(&mut [0; 8]))); }
        103 => { black_box(fill3(black_box(&mut [0; 8]))); }
        104 => { black_box(fill4(black_box(&mut [0; 8]))); }
        105 => { black_box(fill5(black_box(&mut [0; 8]))); }
        106 => { black_box(fill6(black_box(&mut [0; 8]))); }
        107 => { black_box(fill7(black_box(&mut [0; 8]))); }
        108 => { black_box(fill8(black_box(&mut [0; 8]))); }
        109 => { black_box(fill9(black_box(&mut [0; 8]))); }
        110 => { black_box(fill10(black_box(&mut [0; 8]))); }
        111 => { black_box(fill11(black_box(&mut [0; 8]))); }
        112 => { black_box(fill12(black_box(&mut [0; 8]))); }
        113 => { black_box(fill13(black_box(&mut [0; 8]))); }
        114 => { black_box(fill14(black_box(&mut [0; 8]))); }
        115 => { black_box(fill15(black_box(&mut [0; 8]))); }
        116 => { black_box(fill16(black_box(&mut [0; 8]))); }
        117 => { black_box(fill17(black_box(&mut [0; 8]))); }
        118 => { black_box(fill18(black_box(&mut [0; 8]))); }
        119 => { black_box(fill19(black_box(&mut [0; 8]))); }
        120 => { black_box(fill20(black_box(&mut [0; 8]))); }
        121 => { black_box(fill21(black_box(&mut [0; 8]))); }
        122 => { black_box(fill22(black_box(&mut [0; 8]))); }
        123 => { black_box(fill23(black_box(&mut [0; 8]))); }
        124 => { black_box(fill24(black_box(&mut [0; 8]))); }
        125 => { black_box(fill25(black_box(&mut [0; 8]))); }
        126 => { black_box(fill26(black_box(&mut [0; 8]))); }
        127 => { black_box(fill27(black_box(&mut [0; 8]))); }
        128 => { black_box(fill28(black_box(&mut [0; 8]))); }
        129 => { black_box(fill29(black_box(&mut [0; 8]))); }
        130 => { black_box(fill30(black_box(&mut [0; 8]))); }
        131 => { black_box(fill31(black_box(&mut [0; 8]))); }
        132 => { black_box(fill32(black_box(&mut [0; 8]))); }
        133 => { black_box(fill33(black_box(&mut [0; 8]))); }
        134 => { black_box(fill34(black_box(&mut [0; 8]))); }
        135 => { black_box(fill35(black_box(&mut [0; 8]))); }
        136 => { black_box(fill36(black_box(&mut [0; 8]))); }
        137 => { black_box(fill37(black_box(&mut [0; 8]))); }
        138 => { black_box(fill38(black_box(&mut [0; 8]))); }
        139 => { black_box(fill39(black_box(&mut [0; 8]))); }
        1000 => { black_box(m0::f0(black_box(&mut [0; 8]))); }
        1001 => { black_box(m0::f1(black_box(&mut [0; 8]))); }
        1002 => { black_box(m0::f2(black_box(&mut [0; 8]))); }
        1003 => { black_box(m0::f3(black_box(&mut [0; 8]))); }
        1004 => { black_box(m0::f4(black_box(&mut [0; 8]))); }
        1005 => { black_box(m0::f5(black_box(&mut [0; 8]))); }
        1006 => { black_box(m0::f6(black_box(&mut [0; 8]))); }
        1007 => { black_box(m0::f7(black_box(&mut [0; 8]))); }
        1008 => { black_box(m1::f0(black_box(&mut [0; 8]))); }
        1009 => { black_box(m1::f1(black_box(&mut [0; 8]))); }
        1010 => { black_box(m1::f2(black_box(&mut [0; 8]))); }
        1011 => { black_box(m1::f3(black_box(&mut [0; 8]))); }
        1012 => { black_box(m1::f4(black_box(&mut [0; 8]))); }
        1013 => { black_box(m1::f5(black_box(&mut [0; 8]))); }
        1014 => { black_box(m1::f6(black_box(&mut [0; 8]))); }
        1015 => { black_box(m1::f7(black_box(&mut [0; 8]))); }
        1016 => { black_box(m2::f0(black_box(&mut [0; 8]))); }
        1017 => { black_box(m2::f1(black_box(&mut [0; 8]))); }
        1018 => { black_box(m2::f2(black_box(&mut [0; 8]))); }
        1019 => { black_box(m2::f3(black_box(&mut [0; 8]))); }
        1020 => { black_box(m2::f4(black_box(&mut [0; 8]))); }
        1021 => { black_box(m2::f5(black_box(&mut [0; 8]))); }
        1022 => { black_box(m2::f6(black_box(&mut [0; 8]))); }
        1023 => { black_box(m2::f7(black_box(&mut [0; 8]))); }
        1024 => { black_box(m3::f0(black_box(&mut [0; 8]))); }
        1025 => { black_box(m3::f1(black_box(&mut [0; 8]))); }
        1026 => { black_box(m3::f2(black_box(&mut [0; 8]))); }
        1027 => { black_box(m3::f3(black_box(&mut [0; 8]))); }
        1028 => { black_box(m3::f4(black_box(&mut [0; 8]))); }
        1029 => { black_box(m3::f5(black_box(&mut [0; 8]))); }
        1030 => { black_box(m3::f6(black_box(&mut [0; 8]))); }
        1031 => { black_box(m3::f7(black_box(&mut [0; 8]))); }
        1032 => { black_box(m4::f0(black_box(&mut [0; 8]))); }
        1033 => { black_box(m4::f1(black_box(&mut [0; 8]))); }
        1034 => { black_box(m4::f2(black_box(&mut [0; 8]))); }
        1035 => { black_box(m4::f3(black_box(&mut [0; 8]))); }
        1036 => { black_box(m4::f4(black_box(&mut [0; 8]))); }
        1037 => { black_box(m4::f5(black_box(&mut [0; 8]))); }
        1038 => { black_box(m4::f6(black_box(&mut [0; 8]))); }
        1039 => { black_box(m4::f7(black_box(&mut [0; 8]))); }
        1040 => { black_box(m5::f0(black_box(&mut [0; 8]))); }
        1041 => { black_box(m5::f1(black_box(&mut [0; 8]))); }
        1042 => { black_box(m5::f2(black_box(&mut [0; 8]))); }
        1043 => { black_box(m5::f3(black_box(&mut [0; 8]))); }
        1044 => { black_box(m5::f4(black_box(&mut [0; 8]))); }
        1045 => { black_box(m5::f5(black_box(&mut [0; 8]))); }
        1046 => { black_box(m5::f6(black_box(&mut [0; 8]))); }
        1047 => { black_box(m5::f7(black_box(&mut [0; 8]))); }
        1048 => { black_box(m6::f0(black_box(&mut [0; 8]))); }
        1049 => { black_box(m6::f1(black_box(&mut [0; 8]))); }
        1050 => { black_box(m6::f2(black_box(&mut [0; 8]))); }
        1051 => { black_box(m6::f3(black_box(&mut [0; 8]))); }
        1052 => { black_box(m6::f4(black_box(&mut [0; 8]))); }
        1053 => { black_box(m6::f5(black_box(&mut [0; 8]))); }
        1054 => { black_box(m6::f6(black_box(&mut [0; 8]))); }
        1055 => { black_box(m6::f7(black_box(&mut [0; 8]))); }
        1056 => { black_box(m7::f0(black_box(&mut [0; 8]))); }
        1057 => { black_box(m7::f1(black_box(&mut [0; 8]))); }
        1058 => { black_box(m7::f2(black_box(&mut [0; 8]))); }
        1059 => { black_box(m7::f3(black_box(&mut [0; 8]))); }
        1060 => { black_box(m7::f4(black_box(&mut [0; 8]))); }
        1061 => { black_box(m7::f5(black_box(&mut [0; 8]))); }
        1062 => { black_box(m7::f6(black_box(&mut [0; 8]))); }
        1063 => { black_box(m7::f7(black_box(&mut [0; 8]))); }
        1064 => { black_box(m8::f0(black_box(&mut [0; 8]))); }
        1065 => { black_box(m8::f1(black_box(&mut [0; 8]))); }
        1066 => { black_box(m8::f2(black_box(&mut [0; 8]))); }
        1067 => { black_box(m8::f3(black_box(&mut [0; 8]))); }
        1068 => { black_box(m8::f4(black_box(&mut [0; 8]))); }
        1069 => { black_box(m8::f5(black_box(&mut [0; 8]))); }
        1070 => { black_box(m8::f6(black_box(&mut [0; 8]))); }
        1071 => { black_box(m8::f7(black_box(&mut [0; 8]))); }
        1072 => { black_box(m9::f0(black_box(&mut [0; 8]))); }
        1073 => { black_box(m9::f1(black_box(&mut [0; 8]))); }
        1074 => { black_box(m9::f2(black_box(&mut [0; 8]))); }
        1075 => { black_box(m9::f3(black_box(&mut [0; 8]))); }
        1076 => { black_box(m9::f4(black_box(&mut [0; 8]))); }
        1077 => { black_box(m9::f5(black_box(&mut [0; 8]))); }
        1078 => { black_box(m9::f6(black_box(&mut [0; 8]))); }
        1079 => { black_box(m9::f7(black_box(&mut [0; 8]))); }
        1080 => { black_box(m10::f0(black_box(&mut [0; 8]))); }
        1081 => { black_box(m10::f1(black_box(&mut [0; 8]))); }
        1082 => { black_box(m10::f2(black_box(&mut [0; 8]))); }
        1083 => { black_box(m10::f3(black_box(&mut [0; 8]))); }
        1084 => { black_box(m10::f4(black_box(&mut [0; 8]))); }
        1085 => { black_box(m10::f5(black_box(&mut [0; 8]))); }
        1086 => { black_box(m10::f6(black_box(&mut [0; 8]))); }
        1087 => { black_box(m10::f7(black_box(&mut [0; 8]))); }
        1088 => { black_box(m11::f0(black_box(&mut [0; 8]))); }
        1089 => { black_box(m11::f1(black_box(&mut [0; 8]))); }
        1090 => { black_box(m11::f2(black_box(&mut [0; 8]))); }
        1091 => { black_box(m11::f3(black_box(&mut [0; 8]))); }
        1092 => { black_box(m11::f4(black_box(&mut [0; 8]))); }
        1093 => { black_box(m11::f5(black_box(&mut [0; 8]))); }
        1094 => { black_box(m11::f6(black_box(&mut [0; 8]))); }
        1095 => { black_box(m11::f7(black_box(&mut [0; 8]))); }
        1096 => { black_box(m12::f0(black_box(&mut [0; 8]))); }
        1097 => { black_box(m12::f1(black_box(&mut [0; 8]))); }
        1098 => { black_box(m12::f2(black_box(&mut [0; 8]))); }
        1099 => { black_box(m12::f3(black_box(&mut [0; 8]))); }
        1100 => { black_box(m12::f4(black_box(&mut [0; 8]))); }
        1101 => { black_box(m12::f5(black_box(&mut [0; 8]))); }
        1102 => { black_box(m12::f6(black_box(&mut [0; 8]))); }
        1103 => { black_box(m12::f7(black_box(&mut [0; 8]))); }
        1104 => { black_box(m13::f0(black_box(&mut [0; 8]))); }
        1105 => { black_box(m13::f1(black_box(&mut [0; 8]))); }
        1106 => { black_box(m13::f2(black_box(&mut [0; 8]))); }
        1107 => { black_box(m13::f3(black_box(&mut [0; 8]))); }
        1108 => { black_box(m13::f4(black_box(&mut [0; 8]))); }
        1109 => { black_box(m13::f5(black_box(&mut [0; 8]))); }
        1110 => { black_box(m13::f6(black_box(&mut [0; 8]))); }
        1111 => { black_box(m13::f7(black_box(&mut [0; 8]))); }
        1112 => { black_box(m14::f0(black_box(&mut [0; 8]))); }
        1113 => { black_box(m14::f1(black_box(&mut [0; 8]))); }
        1114 => { black_box(m14::f2(black_box(&mut [0; 8]))); }
        1115 => { black_box(m14::f3(black_box(&mut [0; 8]))); }
        1116 => { black_box(m14::f4(black_box(&mut [0; 8]))); }
        1117 => { black_box(m14::f5(black_box(&mut [0; 8]))); }
        1118 => { black_box(m14::f6(black_box(&mut [0; 8]))); }
        1119 => { black_box(m14::f7(black_box(&mut [0; 8]))); }
        1120 => { black_box(m15::f0(black_box(&mut [0; 8]))); }
        1121 => { black_box(m15::f1(black_box(&mut [0; 8]))); }
        1122 => { black_box(m15::f2(black_box(&mut [0; 8]))); }
        1123 => { black_box(m15::f3(black_box(&mut [0; 8]))); }
        1124 => { black_box(m15::f4(black_box(&mut [0; 8]))); }
        1125 => { black_box(m15::f5(black_box(&mut [0; 8]))); }
        1126 => { black_box(m15::f6(black_box(&mut [0; 8]))); }
        1127 => { black_box(m15::f7(black_box(&mut [0; 8]))); }
        1128 => { black_box(m16::f0(black_box(&mut [0; 8]))); }
        1129 => { black_box(m16::f1(black_box(&mut [0; 8]))); }
        1130 => { black_box(m16::f2(black_box(&mut [0; 8]))); }
        1131 => { black_box(m16::f3(black_box(&mut [0; 8]))); }
        1132 => { black_box(m16::f4(black_box(&mut [0; 8]))); }
        1133 => { black_box(m16::f5(black_box(&mut [0; 8]))); }
        1134 => { black_box(m16::f6(black_box(&mut [0; 8]))); }
        1135 => { black_box(m16::f7(black_box(&mut [0; 8]))); }
        1136 => { black_box(m17::f0(black_box(&mut [0; 8]))); }
        1137 => { black_box(m17::f1(black_box(&mut [0; 8]))); }
        1138 => { black_box(m17::f2(black_box(&mut [0; 8]))); }
        1139 => { black_box(m17::f3(black_box(&mut [0; 8]))); }
        1140 => { black_box(m17::f4(black_box(&mut [0; 8]))); }
        1141 => { black_box(m17::f5(black_box(&mut [0; 8]))); }
        1142 => { black_box(m17::f6(black_box(&mut [0; 8]))); }
        1143 => { black_box(m17::f7(black_box(&mut [0; 8]))); }
        1144 => { black_box(m18::f0(black_box(&mut [0; 8]))); }
        1145 => { black_box(m18::f1(black_box(&mut [0; 8]))); }
        1146 => { black_box(m18::f2(black_box(&mut [0; 8]))); }
        1147 => { black_box(m18::f3(black_box(&mut [0; 8]))); }
        1148 => { black_box(m18::f4(black_box(&mut [0; 8]))); }
        1149 => { black_box(m18::f5(black_box(&mut [0; 8]))); }
        1150 => { black_box(m18::f6(black_box(&mut [0; 8]))); }
        1151 => { black_box(m18::f7(black_box(&mut [0; 8]))); }
        1152 => { black_box(m19::f0(black_box(&mut [0; 8]))); }
        1153 => { black_box(m19::f1(black_box(&mut [0; 8]))); }
        1154 => { black_box(m19::f2(black_box(&mut [0; 8]))); }
        1155 => { black_box(m19::f3(black_box(&mut [0; 8]))); }
        1156 => { black_box(m19::f4(black_box(&mut [0; 8]))); }
        1157 => { black_box(m19::f5(black_box(&mut [0; 8]))); }
        1158 => { black_box(m19::f6(black_box(&mut [0; 8]))); }
        1159 => { black_box(m19::f7(black_box(&mut [0; 8]))); }
        1160 => { black_box(m20::f0(black_box(&mut [0; 8]))); }
        1161 => { black_box(m20::f1(black_box(&mut [0; 8]))); }
        1162 => { black_box(m20::f2(black_box(&mut [0; 8]))); }
        1163 => { black_box(m20::f3(black_box(&mut [0; 8]))); }
        1164 => { black_box(m20::f4(black_box(&mut [0; 8]))); }
        1165 => { black_box(m20::f5(black_box(&mut [0; 8]))); }
        1166 => { black_box(m20::f6(black_box(&mut [0; 8]))); }
        1167 => { black_box(m20::f7(black_box(&mut [0; 8]))); }
        1168 => { black_box(m21::f0(black_box(&mut [0; 8]))); }
        1169 => { black_box(m21::f1(black_box(&mut [0; 8]))); }
        1170 => { black_box(m21::f2(black_box(&mut [0; 8]))); }
        1171 => { black_box(m21::f3(black_box(&mut [0; 8]))); }
        1172 => { black_box(m21::f4(black_box(&mut [0; 8]))); }
        1173 => { black_box(m21::f5(black_box(&mut [0; 8]))); }
        1174 => { black_box(m21::f6(black_box(&mut [0; 8]))); }
        1175 => { black_box(m21::f7(black_box(&mut [0; 8]))); }
        1176 => { black_box(m22::f0(black_box(&mut [0; 8]))); }
        1177 => { black_box(m22::f1(black_box(&mut [0; 8]))); }
        1178 => { black_box(m22::f2(black_box(&mut [0; 8]))); }
        1179 => { black_box(m22::f3(black_box(&mut [0; 8]))); }
        1180 => { black_box(m22::f4(black_box(&mut [0; 8]))); }
        1181 => { black_box(m22::f5(black_box(&mut [0; 8]))); }
        1182 => { black_box(m22::f6(black_box(&mut [0; 8]))); }
        1183 => { black_box(m22::f7(black_box(&mut [0; 8]))); }
        1184 => { black_box(m23::f0(black_box(&mut [0; 8]))); }
        1185 => { black_box(m23::f1(black_box(&mut [0; 8]))); }
        1186 => { black_box(m23::f2(black_box(&mut [0; 8]))); }
        1187 => { black_box(m23::f3(black_box(&mut [0; 8]))); }
        1188 => { black_box(m23::f4(black_box(&mut [0; 8]))); }
        1189 => { black_box(m23::f5(black_box(&mut [0; 8]))); }
        1190 => { black_box(m23::f6(black_box(&mut [0; 8]))); }
        1191 => { black_box(m23::f7(black_box(&mut [0; 8]))); }
        1192 => { black_box(m24::f0(black_box(&mut [0; 8]))); }
        1193 => { black_box(m24::f1(black_box(&mut [0; 8]))); }
        1194 => { black_box(m24::f2(black_box(&mut [0; 8]))); }
        1195 => { black_box(m24::f3(black_box(&mut [0; 8]))); }
        1196 => { black_box(m24::f4(black_box(&mut [0; 8]))); }
        1197 => { black_box(m24::f5(black_box(&mut [0; 8]))); }
        1198 => { black_box(m24::f6(black_box(&mut [0; 8]))); }
        1199 => { black_box(m24::f7(black_box(&mut [0; 8]))); }
        1200 => { black_box(m25::f0(black_box(&mut [0; 8]))); }
        1201 => { black_box(m25::f1(black_box(&mut [0; 8]))); }
        1202 => { black_box(m25::f2(black_box(&mut [0; 8]))); }
        1203 => { black_box(m25::f3(black_box(&mut [0; 8]))); }
        1204 => { black_box(m25::f4(black_box(&mut [0; 8]))); }
        1205 => { black_box(m25::f5(black_box(&mut [0; 8]))); }
        1206 => { black_box(m25::f6(black_box(&mut [0; 8]))); }
        1207 => { black_box(m25::f7(black_box(&mut [0; 8]))); }
        1208 => { black_box(m26::f0(black_box(&mut [0; 8]))); }
        1209 => { black_box(m26::f1(black_box(&mut [0; 8]))); }
        1210 => { black_box(m26::f2(black_box(&mut [0; 8]))); }
        1211 => { black_box(m26::f3(black_box(&mut [0; 8]))); }
        1212 => { black_box(m26::f4(black_box(&mut [0; 8]))); }
        1213 => { black_box(m26::f5(black_box(&mut [0; 8]))); }
        1214 => { black_box(m26::f6(black_box(&mut [0; 8]))); }
        1215 => { black_box(m26::f7(black_box(&mut [0; 8]))); }
        1216 => { black_box(m27::f0(black_box(&mut [0; 8]))); }
        1217 => { black_box(m27::f1(black_box(&mut [0; 8]))); }
        1218 => { black_box(m27::f2(black_box(&mut [0; 8]))); }
        1219 => { black_box(m27::f3(black_box(&mut [0; 8]))); }
        1220 => { black_box(m27::f4(black_box(&mut [0; 8]))); }
        1221 => { black_box(m27::f5(black_box(&mut [0; 8]))); }
        1222 => { black_box(m27::f6(black_box(&mut [0; 8]))); }
        1223 => { black_box(m27::f7(black_box(&mut [0; 8]))); }
        1224 => { black_box(m28::f0(black_box(&mut [0; 8]))); }
        1225 => { black_box(m28::f1(black_box(&mut [0; 8]))); }
        1226 => { black_box(m28::f2(black_box(&mut [0; 8]))); }
        1227 => { black_box(m28::f3(black_box(&mut [0; 8]))); }
        1228 => { black_box(m28::f4(black_box(&mut [0; 8]))); }
        1229 => { black_box(m28::f5(black_box(&mut [0; 8]))); }
        1230 => { black_box(m28::f6(black_box(&mut [0; 8]))); }
        1231 => { black_box(m28::f7(black_box(&mut [0; 8]))); }
        1232 => { black_box(m29::f0(black_box(&mut [0; 8]))); }
        1233 => { black_box(m29::f1(black_box(&mut [0; 8]))); }
        1234 => { black_box(m29::f2(black_box(&mut [0; 8]))); }
        1235 => { black_box(m29::f3(black_box(&mut [0; 8]))); }
        1236 => { black_box(m29::f4(black_box(&mut [0; 8]))); }
        1237 => { black_box(m29::f5(black_box(&mut [0; 8]))); }
        1238 => { black_box(m29::f6(black_box(&mut [0; 8]))); }
        1239 => { black_box(m29::f7(black_box(&mut [0; 8]))); }
        _ => { black_box(company::ins(&mut o.a, u, UserStats::default())); }
    }
}
