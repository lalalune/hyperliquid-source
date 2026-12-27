// SPDX-License-Identifier: MIT
//! Independent model of node #115 code at 0x2375e90: rows of the perp annotations of all DEXs. Names are descriptive.
use ext::{clearinghouses::*, map::L1Map};
use std::hint::black_box;
mod dev;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// 112 bytes that start with the category.
#[repr(C)]
pub struct Annotation {
    category: String,
    rest: [u64; 11],
}
/// One DEX in the registry, 0x200 bytes.
#[repr(C)]
pub struct Entry {
    p0: [u64; 0x1e0 / 8],
    annotations: L1Map<usize, Annotation>,
}
#[repr(C)]
pub struct Registry {
    dexs: Dexs,
    entries: Vec<Entry>,
}

impl Registry {
    fn annotated<T>(&self, f: impl Fn(&Annotation) -> T) -> L1Map<String, T> {
        if self.entries.len() != self.dexs.0.len() {
            differ();
        }
        self.entries
            .iter()
            .zip(self.dexs.0.iter())
            .flat_map(|(entry, dex)| entry.annotations.iter().map({ let f = &f; move |(asset, a)| (dex.meta.name(*asset), f(a)) }))
            .collect()
    }
}
#[inline(never)]
fn differ() { black_box(1); }

#[inline(never)]
pub fn categories(r: &Registry) -> L1Map<String, String> {
    r.annotated(|a| a.category.clone())
}
#[inline(never)]
pub fn annotations(r: &Registry) -> L1Map<String, (String, [u64; 6])> {
    r.annotated(|a| (a.category.clone(), [a.rest[0]; 6]))
}

fn main() {
    dev::all(black_box(1));
    black_box((categories as *const (), annotations as *const ()));
}
