// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 FDE 0x44831a0..0x44834f3 (851 B): change one
//! position's leverage in a per-user IndexMap and move the user's margin aggregate from
//! the old to the new margin requirement. Names and field meanings are inferred.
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
    fn margin(&self) -> Ntl {
        let (v0, v1, cap) = if self.szi <= 0 {
            (self.hi, self.lo, self.cap[0])
        } else {
            (self.lo, self.hi, self.cap[1])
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
pub fn update_leverage(
    users: &mut IndexMap<[u8; 20], Agg>,
    user: &[u8; 20],
    asset: u64,
    lev: NonZeroU32,
) {
    let Some(agg) = users.get_mut(user) else {
        return;
    };
    let Some(p) = agg.positions.get_mut(&asset) else {
        return;
    };
    let Some((old, new)) = p.set_leverage(lev) else {
        return;
    };
    agg.total -= old;
    agg.total += new;
}

/// Harness only: sibling user of the outer user-map lookup so it stays out of line.
#[inline(never)]
pub fn other_get(users: &mut IndexMap<[u8; 20], Agg>, user: &[u8; 20]) -> u64 {
    users.get_mut(user).map_or(0, |a| a.total.0)
}

/// Harness only: sibling user of `IndexMap::hash` on `positions` without calling `get_index_of`.
#[inline(never)]
pub fn sib_entry(a: &mut Agg, k: u64) -> u64 {
    a.positions
        .entry(k)
        .or_insert_with(|| Pos {
            px: NonZeroU64::MIN,
            lo: 0,
            hi: 0,
            cap: [0, 0],
            szi: 0,
            lev: NonZeroU32::MIN,
        })
        .lo
}

/// Harness only: sibling user of `IndexMapCore::get_index_of` without calling `IndexMap::get_mut`.
#[inline(never)]
pub fn sib_raw(a: &Agg, h: u64, k: &u64) -> u64 {
    a.positions
        .raw_entry_v1()
        .from_key_hashed_nocheck(h, k)
        .map_or(0, |r| r.1.lo)
}

/// Harness anchor; not a target function.
pub fn anchor() {
    black_box(sib_entry as fn(&mut Agg, u64) -> u64);
    black_box(sib_raw as fn(&Agg, u64, &u64) -> u64);
    black_box(other_get as fn(&mut IndexMap<[u8; 20], Agg>, &[u8; 20]) -> u64);
    black_box(update_leverage as fn(&mut IndexMap<[u8; 20], Agg>, &[u8; 20], u64, NonZeroU32));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_users(pos: Pos, total: u64) -> (IndexMap<[u8; 20], Agg>, [u8; 20]) {
        let user = [0x42u8; 20];
        let mut positions = IndexMap::new();
        positions.insert(7u64, pos);
        let mut users = IndexMap::new();
        users.insert(
            user,
            Agg {
                positions,
                total: Ntl(total),
            },
        );
        (users, user)
    }

    #[test]
    fn updates_margin_and_leverage_on_long_and_short() {
        let pos = Pos {
            px: NonZeroU64::new(100).unwrap(),
            lo: 1_000,
            hi: 10_000,
            cap: [50, 200],
            szi: 10,
            lev: NonZeroU32::new(5).unwrap(),
        };
        let (mut users, user) = make_users(pos, 5_000);
        // long => v0=1000, v1=10000, cap=200, n=10, na=1000, q=50, t1=180, t2=8000, p=9000 => b=8000
        // old = 8000 / 5 = 1600, new = 8000 / 10 = 800, total = 5000 - 1600 + 800 = 4200
        update_leverage(&mut users, &user, 7, NonZeroU32::new(10).unwrap());
        let agg = users.get(&user).unwrap();
        assert_eq!(agg.positions.get(&7).unwrap().lev.get(), 10);
        assert_eq!(agg.total.0, 4_200);
    }

    #[test]
    fn unchanged_or_missing_is_noop() {
        let pos = Pos {
            px: NonZeroU64::new(100).unwrap(),
            lo: 1_000,
            hi: 2_000,
            cap: [0, 0],
            szi: 0,
            lev: NonZeroU32::new(4).unwrap(),
        };
        let (mut users, user) = make_users(pos, 999);
        update_leverage(&mut users, &user, 7, NonZeroU32::new(4).unwrap());
        assert_eq!(users.get(&user).unwrap().total.0, 999);
        update_leverage(&mut users, &user, 99, NonZeroU32::new(2).unwrap());
        assert_eq!(users.get(&user).unwrap().total.0, 999);
    }

    #[test]
    fn saturates_underflow_then_adds_new() {
        let pos = Pos {
            px: NonZeroU64::new(10).unwrap(),
            lo: 500,
            hi: 1_000,
            cap: [0, 0],
            szi: -5,
            lev: NonZeroU32::new(2).unwrap(),
        };
        // short => v0=1000, cap=0 => b=1000, old=500, new=250; total 100 - 500 -> 0 + 250 = 250
        let (mut users, user) = make_users(pos, 100);
        update_leverage(&mut users, &user, 7, NonZeroU32::new(4).unwrap());
        assert_eq!(users.get(&user).unwrap().total.0, 250);
    }
}
