// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
#[derive(Clone)]
pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct Tier {
    pub leverage: std::num::NonZeroU8,
    pub deduction: u64,
    pub upper: Option<u64>,
}
pub type Curve = Map<u64, Tier>;
#[repr(C)]
pub struct View<'a> {
    pub name: &'a str,
    pub tiers: &'a Curve,
    pub meta: usize,
}
#[repr(C)]
pub struct Table {
    pub name: String,
    pub tiers: Curve,
    pub meta: usize,
}

#[inline(always)]
pub fn sort_rows(rows: &mut [(u32, Table)]) {
    rows.sort_by_key(|a| a.0);
}
pub fn sort_snapshot(rows: &mut [(u32, Table)]) {
    sort_rows(rows)
}
#[inline(never)]
pub fn owned(view: View) -> Table {
    Table {
        name: view.name.to_owned(),
        tiers: view.tiers.clone(),
        meta: view.meta,
    }
}
// Projected from the #115 LazyLock result. Keys 1..=255 each have one tier.
pub fn builtin() -> [Curve; 256] {
    std::array::from_fn(|i| {
        let mut rows = VecDeque::new();
        if let Some(leverage) = std::num::NonZeroU8::new(i as u8) {
            rows = VecDeque::from([(
                0,
                Tier {
                    leverage,
                    deduction: 0,
                    upper: None,
                },
            )]);
        }
        Map::Small(rows)
    })
}
const _: () = {
    assert!(std::mem::size_of::<Curve>() == 32);
    assert!(std::mem::size_of::<(u64, Tier)>() == 40);
    assert!(std::mem::offset_of!(Tier, upper) == 0);
    assert!(std::mem::offset_of!(Tier, deduction) == 16);
    assert!(std::mem::offset_of!(Tier, leverage) == 24);
    assert!(std::mem::size_of::<Table>() == 64);
    assert!(std::mem::offset_of!(Table, tiers) == 24);
    assert!(std::mem::offset_of!(Table, meta) == 56);
    assert!(std::mem::size_of::<(u32, Table)>() == 72);
};
