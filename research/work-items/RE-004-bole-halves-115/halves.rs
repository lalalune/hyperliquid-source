#[path = "../../../src/node115-base/src/l1_map.rs"]
#[allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::{cell::Cell, mem::MaybeUninit};
#[repr(C)]
pub struct State {
    header: [u64; 11],
    tokens: L1Map<usize, [u64; 22]>,
}
#[repr(C)]
pub struct Keys<'a>(&'a State, &'a Cell<usize>, &'a usize);
#[repr(C)]
pub struct Part(u64, u64, MaybeUninit<u64>);
#[inline]
fn part(s: &State, k: &Cell<usize>, [base, amt]: [u64; 2], field: usize) -> Part {
    let Some(data) = s.tokens.get(&k.get()) else {
        return Part(0, base, MaybeUninit::uninit());
    };
    let product = amt as u128 * data[field] as u128;
    let limit = 100_000_000_000_000u128;
    let valid = (product >> 64) < limit;
    Part(
        valid as u64,
        base,
        MaybeUninit::new((product / limit) as u64),
    )
}
#[unsafe(no_mangle)]
pub fn halves([a, x, b, y]: [u64; 4], keys: Keys<'_>) -> [Part; 2] {
    [
        part(keys.0, keys.1, [a, x], 11),
        part(keys.0, keys.1, [b, y], 15),
    ]
}

#[cfg(test)]
mod controls;
