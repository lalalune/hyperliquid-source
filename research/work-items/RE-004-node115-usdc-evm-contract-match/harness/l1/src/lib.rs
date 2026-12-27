// SPDX-License-Identifier: MIT
//! Clean-room harness crate for node #115 USDC EVM contract setter twins
//! (`0x55c86c0`, `0x55c8120`, `0x2c552f0`).
#![forbid(unsafe_code)]

use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;

pub mod spot_meta;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

#[derive(Default)]
#[repr(C)]
pub struct Totals {
    pub a: [u64; 2],
    pub x: i64,
    pub y: i64,
    pub b: [u64; 2],
    pub at: chrono::NaiveDateTime,
    pub f0: bool,
    pub f1: Option<bool>,
    pub f2: bool,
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
pub fn od0(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[0]);
}
#[inline(never)]
pub fn od1(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[1]);
}
#[inline(never)]
pub fn od2(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[0]);
}
#[inline(never)]
pub fn od3(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[1]);
}
#[inline(never)]
pub fn od4(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[0]);
}
#[inline(never)]
pub fn od5(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[1]);
}
#[inline(never)]
pub fn od6(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[0]);
}
#[inline(never)]
pub fn od7(m: &mut IndexMap<Address, Totals>, k: &Address) {
    black_box(&mut m.entry(*k).or_default().a[1]);
}

/// Keeps `IndexMap<Address, Totals>` helpers out-of-line as in node #115.
pub fn anchor_maps() {
    od0(black_box(&mut IndexMap::new()), black_box(&Address([0; 20])));
    od1(black_box(&mut IndexMap::new()), black_box(&Address([1; 20])));
    od2(black_box(&mut IndexMap::new()), black_box(&Address([2; 20])));
    od3(black_box(&mut IndexMap::new()), black_box(&Address([3; 20])));
    od4(black_box(&mut IndexMap::new()), black_box(&Address([4; 20])));
    od5(black_box(&mut IndexMap::new()), black_box(&Address([5; 20])));
    od6(black_box(&mut IndexMap::new()), black_box(&Address([6; 20])));
    od7(black_box(&mut IndexMap::new()), black_box(&Address([7; 20])));
    exercise(
        black_box(&mut IndexMap::<Address, Totals>::new()),
        black_box(&Address([1; 20])),
    );
}
