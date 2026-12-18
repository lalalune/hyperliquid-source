// SPDX-License-Identifier: MIT
use tiers::{Tier, Value};
// Successor order as in the MIT RE-007 tier-links probe for 0x37c0740.
fn pairs(rows: &[Tier]) -> Vec<(u64, Value)> {
    let successors = rows.iter().skip(1).map(Some).chain(std::iter::once(None));
    rows.iter()
        .zip(successors)
        .map(|(t, n)| {
            (
                t.lower,
                Value {
                    upper: n.map(|v| v.lower),
                    deduction: t.deduction,
                    leverage: t.leverage,
                },
            )
        })
        .collect()
}
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
// Static codegen probe. The linked jemalloc implementation is outside this build.
struct Jem;
extern "C" {
    fn _rjem_realloc(p: *mut u8, s: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, s: usize, f: i32) -> *mut u8;
    fn _rjem_malloc(s: usize) -> *mut u8;
    fn _rjem_mallocx(s: usize, f: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32);
}
unsafe impl GlobalAlloc for Jem {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 && l.align() <= l.size() {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, s: usize) -> *mut u8 {
        if l.align() <= 16 && l.align() <= s {
            _rjem_realloc(p, s)
        } else {
            _rjem_rallocx(p, s, l.align().trailing_zeros() as i32)
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = if l.align() <= 16 && l.align() <= l.size() {
            0
        } else {
            l.align().trailing_zeros() as i32
        };
        _rjem_sdallocx(p, l.size(), flags)
    }
}
#[global_allocator]
static ALLOC: Jem = Jem;
pub struct Wire {
    name: String,
    tiers: Vec<Tier>,
    meta: u64,
}
pub enum Storage {
    Flat(VecDeque<(u64, Value)>),
    Tree(BTreeMap<u64, Value>),
}
pub struct Table {
    pub name: String,
    pub rows: Storage,
    pub meta: u64,
}
#[inline(never)]
pub fn build(mut rows: Vec<(u64, Value)>) -> Storage {
    #[cfg(not(local_sort))]
    tiers::sort_rows(&mut rows);
    #[cfg(local_sort)]
    rows.sort_by_key(|r| r.0);
    rows.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(&mut a.1, &mut b.1);
            true
        } else {
            false
        }
    });
    finish(rows)
}
#[inline(always)]
fn finish(rows: Vec<(u64, Value)>) -> Storage {
    if rows.len() > 64 {
        Storage::Tree(rows.into_iter().collect())
    } else {
        let mut d = VecDeque::from(rows);
        d.shrink_to_fit();
        Storage::Flat(d)
    }
}
#[no_mangle]
pub fn convert(w: Wire) -> Table {
    #[cfg(not(local_sort))]
    let Wire { meta, name, tiers } = w;
    #[cfg(local_sort)]
    let Wire { name, tiers, meta } = w;
    let rows = build(pairs(&tiers));
    Table { name, rows, meta }
}

// Separate probe for the other caller of build, not a match for the initializer.
#[cfg(builtin)]
#[no_mangle]
pub fn builtins() -> [Storage; 256] {
    let mut tables = [const { Storage::Flat(VecDeque::new()) }; 256];
    for i in 1usize..256 {
        let mut map = BTreeMap::new();
        map.insert(
            0,
            Value {
                upper: None,
                deduction: 0,
                leverage: std::num::NonZeroU8::new(i as u8).unwrap(),
            },
        );
        tables[i] = build(map.into_iter().collect());
    }
    tables
}
