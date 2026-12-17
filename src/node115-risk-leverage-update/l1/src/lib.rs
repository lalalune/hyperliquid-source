// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 FDE 0x44831a0..0x44834f3 (851 B): change one
//! position's leverage in a per-user IndexMap and move the user's margin aggregate from
//! the old to the new margin requirement. Names and field meanings are inferred.
#![forbid(unsafe_code)]

pub mod qtys;

use indexmap::IndexMap;
use qtys::{Ntl, Sz};
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};

/// Bucket value of the per-user position map: 0x38 bytes, placed first in the 0x48-byte
/// indexmap bucket (hash +0x38, key +0x40). The target bucket order needs a niche near
/// the start of the value; NonZeroU64 for px is an inference that reproduces it.
pub struct Pos {
    pub px: NonZeroU64,
    pub lo: u64,
    pub hi: u64,
    pub cap: [u64; 2],
    pub szi: i64,
    pub lev: NonZeroU32,
}

/// Map value of the user map: position map (0x48 bytes incl. hasher) and aggregate at +0x48.
pub struct Agg {
    pub positions: IndexMap<u64, Pos>,
    pub total: Ntl,
}

#[inline]
fn ntl(v: u64) -> Option<u64> {
    if v < i64::MAX as u64 { Some(v) } else { None }
}

impl Pos {
    #[inline]
    fn bound(&self) -> u64 {
        let long = self.szi > 0;
        let (v0, v1) = if long { (self.lo, self.hi) } else { (self.hi, self.lo) };
        let cap = self.cap[long as usize];
        let n = Sz(self.szi.unsigned_abs());
        let f = || -> Option<u64> {
            if cap == 0 || cap > v1 {
                return None;
            }
            let q = v1 / cap;
            let na = ntl(n.0.checked_mul(self.px.get())?)?;
            let t1 = cap.checked_sub((n * 2).0)?;
            let t2 = v1.checked_sub(2 * na)?;
            let p = ntl(q.checked_mul(t1)?)?;
            Some(t2.min(p).max(v0))
        };
        f().unwrap_or(v0)
    }

    #[inline]
    fn margin(&self) -> Ntl {
        Ntl(self.bound() / u64::from(self.lev.get()))
    }

    /// Returns (old margin, new margin), or None when the leverage is unchanged.
    #[inline]
    fn set_leverage(&mut self, lev: NonZeroU32) -> Option<(Ntl, Ntl)> {
        if self.lev == lev {
            return None;
        }
        let old = self.margin();
        self.lev = lev;
        Some((old, self.margin()))
    }
}

#[inline(never)]
pub fn update_leverage(users: &mut IndexMap<[u8; 20], Agg>, user: &[u8; 20], asset: u64, lev: NonZeroU32) {
    let Some(agg) = users.get_mut(user) else { return };
    let Some(p) = agg.positions.get_mut(&asset) else { return };
    let Some((old, new)) = p.set_leverage(lev) else { return };
    agg.total -= old;
    agg.total += new;
}

/// Harness only: other users of the map helpers so they stay out of line.
#[inline(never)]
pub fn other_get(users: &mut IndexMap<[u8; 20], Agg>, user: &[u8; 20]) -> u64 {
    users.get_mut(user).map_or(0, |a| a.total.0)
}

/// Harness only: other users of the position-map lookup.
#[inline(never)]
pub fn other_pos(a: &mut Agg, k: u64) -> u64 {
    a.positions.get_mut(&k).map_or(0, |p| p.lo)
}
#[inline(never)]
pub fn other_pos2(a: &Agg, k: u64) -> u64 {
    a.positions.get(&k).map_or(0, |p| p.hi)
}
#[inline(never)]
pub fn other_pos3(a: &Agg, k: u64) -> bool {
    a.positions.contains_key(&k)
}

/// Harness only: other u64-keyed maps, so the shared u64 hash stays out of line
/// as it is in the target (0x47172c0 has many callers there).
#[inline(never)]
pub fn other_map_a(m: &IndexMap<u64, u8>, k: u64) -> u8 {
    m.get(&k).copied().unwrap_or(0)
}
#[inline(never)]
pub fn other_map_b(m: &IndexMap<u64, u32>, k: u64) -> u32 {
    m.get(&k).copied().unwrap_or(0)
}
#[inline(never)]
pub fn other_map_c(m: &mut IndexMap<u64, u16>, k: u64) -> u16 {
    *m.entry(k).or_insert(1)
}

/// Harness caller; not a target function.
#[inline(never)]
pub fn anchor() {
    let mut users: IndexMap<[u8; 20], Agg> = black_box(IndexMap::new());
    let user = black_box([7u8; 20]);
    update_leverage(&mut users, &user, black_box(3), NonZeroU32::new(black_box(5)).unwrap_or(NonZeroU32::MIN));
    black_box(other_get(&mut users, &user));
    let ma: IndexMap<u64, u8> = black_box(IndexMap::new());
    let mb: IndexMap<u64, u32> = black_box(IndexMap::new());
    let mut mc: IndexMap<u64, u16> = black_box(IndexMap::new());
    black_box((other_map_a(&ma, 1), other_map_b(&mb, 2), other_map_c(&mut mc, 3)));
}
