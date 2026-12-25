// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Plan that splits an amount into both sides of an outcome (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use indexmap::IndexMap;
use std::hint::black_box;

/// Outcome row, 0x90 bytes aligned to 16: tokens of the two sides at +0x18 and +0x38.
#[repr(C)]
#[derive(Default, Clone)]
pub struct Outcome { pub wide: u128, pub b: u64, pub token0: u64, pub c: [u64; 3], pub token1: u64, pub d: [u64; 10] }
#[repr(C)]
pub struct Registry { pub head: [u64; 18], pub outcomes: IndexMap<u64, Outcome> }

#[derive(Clone, Copy, Default)]
pub struct Side { pub outcome: u64, pub token: u64 }
#[derive(Clone, Copy, Default)]
pub struct Leg { pub side: Side, pub units: u64 }
#[repr(u64)]
pub enum Kind { A([u64; 20]) = 0, B([u64; 20]) = 1, C = 2 }
/// The amount to split. The cell makes the reference one that may change, so its first 16 bytes are read twice as in the node.
pub struct Input { pub side: Side, pub units: u64, pub cell: std::cell::UnsafeCell<()> }
pub struct Plan { pub kind: Kind, pub single: Vec<Leg>, pub legs: Vec<Leg>, pub mode: u8 }

impl Registry {
    /// Outcome by id, or refusal code 4 (the same function stands alone at 0x3c068c0).
    pub fn outcome(&self, id: u64) -> Result<&Outcome, u8> { self.outcomes.get(&id).ok_or(4) }

    /// 0x3c025e0: one unit of each side for every 1,000 of the input; no plan when that is zero.
    #[inline(never)]
    pub fn split_plan(&self, input: &Input) -> Result<Option<Plan>, u8> {
        let (side, total) = (input.side, input.units);
        let id = side.outcome;
        let o = self.outcome(id)?;
        let (t0, t1) = (o.token0, o.token1);
        let units = total / 1000;
        if units == 0 { return Ok(None) }
        let single = vec![Leg { side, units: total }];
        Ok(Some(Plan {
            kind: Kind::C,
            single,
            legs: vec![Leg { side: Side { outcome: id, token: t0 }, units }, Leg { side: Side { outcome: id, token: t1 }, units }],
            mode: 0,
        }))
    }
}

/// Other users of u64-keyed maps, so that hash and lookup stay out of line as in the node.
#[inline(never)]
fn exercise<V: Default>(m: &mut IndexMap<u64, V>, k: &u64) {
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

fn main() {
    macro_rules! users { ($($v:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $v>::new()), black_box(&42u64));)* }; }
    users!(Outcome, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]));
    black_box(Registry::split_plan as fn(&Registry, &Input) -> Result<Option<Plan>, u8>);
}
