#![forbid(unsafe_code)]
//! Keep a position count and a total open interest in step with one position.

use std::hint::black_box;

use crate::qty::SignedSz;
use crate::smallmap::SmallMap;

pub type User = [u8; 20];

pub struct Watch {
    pub words: [u64; 4],
}

impl Watch {
    /// Boundary for `0x4483500` (body not modelled).
    #[inline(never)]
    pub(crate) fn on_change(&mut self, user: User, asset: usize, sz: SignedSz) {
        black_box((&user, asset, sz.0));
        self.words[0] = black_box(0);
    }
}

#[repr(C)]
pub struct Context<'a> {
    pub user: User,                   // +0x00
    pub watch: Option<&'a mut Watch>, // +0x18
}

/// Boundary for the entry calls `0x3ccaf90` and `0x3f15db0` (bodies not modelled).
pub struct Entry<'a> {
    pub words: [u64; 6],
    pub slot: &'a mut SignedSz,
}

impl<'a> Entry<'a> {
    #[inline(never)]
    pub(crate) fn or_default(self) -> &'a mut SignedSz {
        black_box(&self.words);
        self.slot
    }
}

pub struct Totals {
    pub slot: SignedSz,
}

impl Totals {
    #[inline(never)]
    pub(crate) fn entry(&mut self, asset: usize) -> Entry<'_> {
        black_box(asset);
        Entry { words: black_box([0; 6]), slot: &mut self.slot }
    }
}

/// Target `0x4206f70` (404 B).
#[inline(never)]
pub fn change_4206f70(asset: usize, old: SignedSz, new: SignedSz, count: &mut u64, totals: Option<&mut Totals>, context: &mut Context<'_>) {
    if old.0 == 0 && new.0 != 0 {
        *count = count.saturating_add(1);
    }
    if new.0 == 0 && old.0 != 0 && *count > 0 {
        *count -= 1;
    }
    if let Some(totals) = totals {
        let total = totals.entry(asset).or_default();
        *total -= old.abs().signed();
        *total += new.abs().signed();
    }
    if let Some(watch) = &mut context.watch {
        if new != old {
            watch.on_change(context.user, asset, new);
        }
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(change_4206f70 as fn(usize, SignedSz, SignedSz, &mut u64, Option<&mut Totals>, &mut Context<'_>));
}
