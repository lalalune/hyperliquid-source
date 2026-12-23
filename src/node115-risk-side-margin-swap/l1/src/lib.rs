// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 FDE 0x4483920..0x4483baa (650 B): the margin aggregate of
//! one user with the margin of one position replaced by a side bound of that position divided by its
//! leverage. Same data model as src/node115-risk-leverage-update (sibling 0x44831a0). Names and field
//! meanings are inferred.
#![forbid(unsafe_code)]

pub mod qtys;

use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;
use qtys::{Ntl, Sz};
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};

/// Bucket value of the per-user position map: 0x38 bytes, placed first in the 0x48-byte
/// indexmap bucket (hash +0x38, key +0x40). The target bucket order needs a niche near
/// the start of the value; NonZeroU64 for px is an inference that reproduces it.
pub struct Pos {
    pub px: NonZeroU64,
    pub lh: [u64; 2],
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
    fn margin(&self) -> Ntl {
        let (v0, v1, cap) = if self.szi <= 0 {
            (self.lh[1], self.lh[0], self.cap[0])
        } else {
            (self.lh[0], self.lh[1], self.cap[1])
        };
        let n = Sz(self.szi.unsigned_abs());
        let na = n.0.checked_mul(self.px.get()).and_then(ntl);
        let lev = u64::from(self.lev.get());
        if cap == 0 || cap > v1 {
            return Ntl(v0 / lev);
        }
        let q = NonZeroU64::new(v1 / cap);
        let Some((q, na)) = q.zip(na) else {
            return Ntl(v0 / lev);
        };
        let n2 = (n * 2).0;
        let b = if (cap < n2) | (v1 < (na << 1)) {
            v0
        } else {
            let t1 = cap - n2;
            let t2 = v1 - (na << 1);
            match q.get().checked_mul(t1).and_then(ntl) {
                Some(p) => v0.max(p.min(t2)),
                None => v0,
            }
        };
        Ntl(b / lev)
    }
}

/// Harness only: sibling user of `IndexMap::hash` on `positions` without calling `get_index_of`.
#[inline(never)]
pub fn sib_entry(a: &mut Agg, k: u64) -> u64 {
    a.positions
        .entry(k)
        .or_insert_with(|| Pos {
            px: NonZeroU64::MIN,
            lh: [0, 0],
            cap: [0, 0],
            szi: 0,
            lev: NonZeroU32::MIN,
        })
        .lh[0]
}

/// Harness only: sibling user of `IndexMapCore::get_index_of` without calling `IndexMap::get_mut`.
#[inline(never)]
pub fn sib_raw(a: &Agg, h: u64, k: &u64) -> u64 {
    a.positions
        .raw_entry_v1()
        .from_key_hashed_nocheck(h, k)
        .map_or(0, |r| r.1.lh[0])
}


/// Side selecting one of the two position bounds `lh` (inferred).
#[derive(Clone, Copy)]
pub enum Side {
    A,
    B,
}

/// Returns 0 for a reserved user (opaque predicate, 0x421a520 in the target) or an unknown user, the
/// user aggregate when the asset has no position, and otherwise aggregate + bound/leverage - margin
/// with the saturating, reporting `Ntl` operators of impl_ntl.rs:26.
///
/// `as_ref()` makes the closure take `&&Pos`, so the position is not a noalias closure argument and
/// the leverage is reloaded after the overflow report, as in the target. It is a build device found by
/// search; the target source may express this differently.
#[inline(never)]
pub fn swapped_margin(users: &IndexMap<[u8; 20], Agg>, user: &[u8; 20], asset: u64, side: Side) -> Ntl {
    if side_margin_sink::reserved(user) {
        return Ntl(0);
    }
    let Some(agg) = users.get(user) else {
        return Ntl(0);
    };
    agg.positions.get(&asset).as_ref().map_or(agg.total, |p| {
        agg.total + Ntl(p.lh[side as usize] / u64::from(p.lev.get())) - p.margin()
    })
}

/// Harness only: extra callers keep `IndexMap::get` (0x47171f0 in the target) out of line.
#[inline(never)]
pub fn other_get2(users: &IndexMap<[u8; 20], Agg>, user: &[u8; 20]) -> u64 {
    users.get(user).map_or(0, |a| a.total.0)
}

/// Harness only: extra callers keep `IndexMap::get` (0x47171f0 in the target) out of line.
#[inline(never)]
pub fn other_get3(users: &IndexMap<[u8; 20], Agg>, user: &[u8; 20]) -> u64 {
    users.get(user).map_or(3, |a| a.positions.len() as u64)
}

/// Harness only: extra callers keep `IndexMap::get` (0x47171f0 in the target) out of line.
#[inline(never)]
pub fn other_get4(users: &IndexMap<[u8; 20], Agg>, user: &[u8; 20]) -> u64 {
    users.get(user).map_or(4, |a| a.positions.len() as u64)
}

/// Harness only: extra callers keep `IndexMap::get` (0x47171f0 in the target) out of line.
#[inline(never)]
pub fn other_get5(users: &IndexMap<[u8; 20], Agg>, user: &[u8; 20]) -> u64 {
    users.get(user).map_or(5, |a| a.positions.len() as u64)
}

/// Harness anchor; not a target function.
pub fn anchor() {
    black_box(other_get3 as fn(&IndexMap<[u8; 20], Agg>, &[u8; 20]) -> u64);
    black_box(other_get4 as fn(&IndexMap<[u8; 20], Agg>, &[u8; 20]) -> u64);
    black_box(other_get5 as fn(&IndexMap<[u8; 20], Agg>, &[u8; 20]) -> u64);

    black_box(swapped_margin as fn(&IndexMap<[u8; 20], Agg>, &[u8; 20], u64, Side) -> Ntl);
    black_box(other_get2 as fn(&IndexMap<[u8; 20], Agg>, &[u8; 20]) -> u64);
    black_box(sib_entry as fn(&mut Agg, u64) -> u64);
    black_box(sib_raw as fn(&Agg, u64, &u64) -> u64);
}

