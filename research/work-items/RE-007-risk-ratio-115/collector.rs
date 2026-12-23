// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use amounts::Ntl;
use rows::Positions;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Row {
    pub before: [u64; 4],
    pub mark: u64,
    pub after: [u64; 7],
}

type Entry = (u64, i64, Ntl, Ntl);

#[inline(never)]
pub fn gather(
    positions: &Positions,
    // A descriptor reference is one word. A slice would shift all later captures.
    oracle: &Vec<Row>,
    total: &u64,
    other: &u64,
    scale: &i64,
    balance: &mut Ntl,
) -> Vec<Entry> {
    positions
        .iter()
        .filter(|(_, p)| p.size != 0 && p.leverage.mode == 0)
        .map(|(asset, p)| (*asset, p))
        .filter_map(move |(asset, p)| {
            let px = oracle[(asset % 10_000) as usize].mark;
            let product = Ntl(i64::try_from(px)
                .ok()
                .and_then(|n| n.checked_mul(p.size))
                .unwrap());
            if *total == 0 {
                return None;
            }
            // +0x58 is present in the caller but no load through it survives.
            let _captured = other;
            let ratio = product.0.unsigned_abs() as f64 / *total as f64;
            let value = Ntl(ntl_share_qtys::ntl_i64_from_f64(*scale as f64 * ratio));
            let delta = value - product;
            *balance = *balance - value;
            Some((asset, p.size, delta, product))
        })
        .collect()
}

fn main() {
    black_box(gather as fn(_, _, _, _, _, _) -> _);
}

#[cfg(test)]
mod cases;
