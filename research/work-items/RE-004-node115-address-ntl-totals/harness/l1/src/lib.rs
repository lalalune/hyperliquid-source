// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of two node 115 FDEs with one source shape:
//! `0x54e5aa0` (369 B, map at state +0x14d8) and `0x54e5c20` (369 B, map at
//! state +0x968). Each does `totals.entry(user).or_default()` on an
//! `IndexMap<Address, Totals>`, divides a signed amount by 10_000, adds it to
//! `Totals.x` (+0x10) and, unless a flag is set, to `Totals.y` (+0x18). Both adds
//! report through the qtys overflow sink (GOT 0x64e4ea8, Location
//! `l1/src/qtys/impl_ntl.rs:683:1`) and then saturate.
//!
//! Observed: offsets, the 20-byte key hashed by one `write` (IndexMap::hash
//! 0x4ef4560), RawTable::find 0x4eff000, out-of-line Entry::or_default 0x582c250
//! (83 callers in the binary; 96-byte bucket, value at +8, default stores
//! 0xf6401a = chrono NaiveDate 1970-01-01 at value +0x30, then 0/0, bytes 0, 2, 0),
//! signed /10_000, the flag tested as bit 0 of a 64-bit argument register.
//! Inferred, not observed: all names, the Totals fields other than x/y, that the
//! flag is byte 0 of an 8-byte by-value aggregate (modelled as repr(C) Ctx), and
//! the meaning of the amount. The od*/exercise users stand in for the other users
//! of these indexmap instances in the real crate (keep hash and or_default out of line).
//!
//! The same packet also reconstructs `0x54e0ec0` (379 B, map at +0x968) and
//! `0x54e1040` (379 B, map at +0x14d8): first a local call (0x3bfa910) on the
//! state field at +0x80 with a copy of the key, three passed-through arguments
//! and a literal 0, then `Ntli::from(Ntl)` (`try_into().unwrap()`, Location
//! `l1/src/qtys/mod.rs:847:1`), then `entry(user).or_default()` and
//! `Totals.y += -(v / 10_000)` with the same overflow alert. `sub_note` stands in
//! for 0x3bfa910 (body not modelled; it must consume the key and see other flag
//! values so that the caller keeps the copy and the literal 0).
#![forbid(unsafe_code)]

use indexmap::IndexMap;
use std::hint::black_box;
use std::hash::{Hash, Hasher};
use std::panic::Location;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);
impl Hash for Address {
    fn hash<H: Hasher>(&self, h: &mut H) { h.write(&self.0); }
}

#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

#[derive(Clone, Copy, Default)]
pub struct Ntli(pub i64);
impl std::ops::AddAssign for Ntli {
    fn add_assign(&mut self, rhs: Self) {
        match self.0.checked_add(rhs.0) {
            Some(v) => self.0 = v,
            None => {
                quantity_alert(0, Location::caller());
                self.0 = self.0.saturating_add(rhs.0);
            }
        }
    }
}

#[derive(Default)]
#[repr(C)]
pub struct Totals {
    pub a: [u64; 2],
    pub x: Ntli,
    pub y: Ntli,
    pub b: [u64; 2],
    pub at: chrono::NaiveDateTime,
    pub f0: bool,
    pub f1: Option<bool>,
    pub f2: bool,
}

#[repr(C)]
pub struct St {
    pub pad0: [u8; 0x80],
    pub sub: Sub,
    pub pad: [u8; 0x14d8 - 0x80 - std::mem::size_of::<Sub>()],
    pub totals: IndexMap<Address, Totals>,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Ctx { pub flag: bool, pub b: bool, pub n: u32 }

impl St {
    #[inline(never)]
    pub fn add_ntl_a(&mut self, user: Address, amount: i64, ctx: Ctx) {
        let flag = ctx.flag;
        let t = self.totals.entry(user).or_default();
        let d = Ntli(amount / 10_000);
        t.x += d;
        t.y += if flag { Ntli(0) } else { d };
    }
}

#[repr(C)]
pub struct St2 {
    pub pad0: [u8; 0x80],
    pub sub: Sub,
    pub pad: [u8; 0x968 - 0x80 - std::mem::size_of::<Sub>()],
    pub totals: IndexMap<Address, Totals>,
}

impl St2 {
    #[inline(never)]
    pub fn add_ntl_b(&mut self, user: Address, amount: i64, ctx: Ctx) {
        let flag = ctx.flag;
        let t = self.totals.entry(user).or_default();
        let d = Ntli(amount / 10_000);
        t.x += d;
        t.y += if flag { Ntli(0) } else { d };
    }
}


pub struct Sub { pub last: IndexMap<Address, (u64, bool, u64, u64)>, pub pad: [u64; 0] }

#[inline(never)]
pub(crate) fn sub_note(s: &mut Sub, user: Address, a: u64, f: bool, b: u64, c: u64) {
    s.last.insert(user, (a, f, b, c));
}

#[derive(Clone, Copy)]
pub struct Ntl(pub u64);
impl From<Ntl> for Ntli {
    fn from(x: Ntl) -> Self { Ntli(i64::try_from(x.0).unwrap()) }
}
impl std::ops::Neg for Ntli { type Output = Self; fn neg(self) -> Self { Ntli(-self.0) } }
impl std::ops::Div<i64> for Ntli { type Output = Self; fn div(self, d: i64) -> Self { Ntli(self.0 / d) } }

impl St {
    #[inline(never)]
    pub fn take_ntl_b(&mut self, user: Address, a: u64, b: u64, c: u64, amount: Ntl) {
        sub_note(&mut self.sub, user, a, false, b, c);
        let v = Ntli::from(amount);
        let t = self.totals.entry(user).or_default();
        t.y += -(v / 10_000);
    }
}
impl St2 {
    #[inline(never)]
    pub fn take_ntl_a(&mut self, user: Address, a: u64, b: u64, c: u64, amount: Ntl) {
        sub_note(&mut self.sub, user, a, false, b, c);
        let v = Ntli::from(amount);
        let t = self.totals.entry(user).or_default();
        t.y += -(v / 10_000);
    }
}

#[inline(never)]
fn exercise<V: Default>(m: &mut IndexMap<Address, V>, k: &Address) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

#[inline(never)]
pub fn od0(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[0]); }
#[inline(never)]
pub fn od1(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[1]); }
#[inline(never)]
pub fn od2(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[0]); }
#[inline(never)]
pub fn od3(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[1]); }
#[inline(never)]
pub fn od4(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[0]); }
#[inline(never)]
pub fn od5(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[1]); }
#[inline(never)]
pub fn od6(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[0]); }
#[inline(never)]
pub fn od7(m: &mut IndexMap<Address, Totals>, k: &Address) { black_box(&mut m.entry(*k).or_default().a[1]); }
pub fn anchor(m: &mut St, m2: &mut St2) {
    od0(black_box(&mut IndexMap::new()), black_box(&Address([0; 20])));
    od1(black_box(&mut IndexMap::new()), black_box(&Address([1; 20])));
    od2(black_box(&mut IndexMap::new()), black_box(&Address([2; 20])));
    od3(black_box(&mut IndexMap::new()), black_box(&Address([3; 20])));
    od4(black_box(&mut IndexMap::new()), black_box(&Address([4; 20])));
    od5(black_box(&mut IndexMap::new()), black_box(&Address([5; 20])));
    od6(black_box(&mut IndexMap::new()), black_box(&Address([6; 20])));
    od7(black_box(&mut IndexMap::new()), black_box(&Address([7; 20])));
    exercise(black_box(&mut IndexMap::<Address, Totals>::new()), black_box(&Address([1; 20])));
    m.add_ntl_a(black_box(Address([1; 20])), black_box(5), black_box(Ctx { flag: true, b: false, n: 3 }));
    m2.add_ntl_b(black_box(Address([2; 20])), black_box(7), black_box(Ctx { flag: false, b: true, n: 4 }));
    m.take_ntl_b(black_box(Address([3; 20])), black_box(1), black_box(2), black_box(3), black_box(Ntl(4)));
    m2.take_ntl_a(black_box(Address([3; 20])), black_box(1), black_box(2), black_box(3), black_box(Ntl(4)));
    sub_note(black_box(&mut m.sub), black_box(Address([5; 20])), black_box(1), black_box(true), black_box(2), black_box(3));
}
