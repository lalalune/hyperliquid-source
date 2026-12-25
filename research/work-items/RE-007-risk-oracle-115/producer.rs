// SPDX-License-Identifier: MIT
//! RE-007 #3916. Producer of the mark pass input map. The 48-byte
//! range/filter/map iterator follows the capture order in #115 0x274fa48.
#![allow(dead_code)]
#[cfg(not(test))]
use std::hint::black_box;
include!("state.rs");
#[cfg(test)]
include!("width.rs");
impl Meta {
    fn key(&self, i: usize) -> usize {
        self.dex * 10000 + i
    }
}
type Pair = (usize, (Option<i64>, f64));
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn margin(state: &State, key: usize) -> f64;
}
impl State {
    #[inline(always)]
    fn amount(&self, key: usize) -> i64 {
        self.amounts.get(&key).copied().unwrap_or(0)
    }
    #[inline(always)]
    fn mark(&self, key: usize) -> u64 {
        self.rows[key % 10000][1][0]
    }
    #[inline(always)]
    fn item(&self, key: usize, factor: &f64) -> Pair {
        let band = margin(self, key) * factor;
        let mark = self.mark(key);
        let amount = self.amount(key);
        let value = i64::try_from(mark).ok().and_then(|m| amount.checked_mul(m));
        (key, (value, band))
    }
}
#[inline(never)]
fn collect<I: Iterator<Item = Pair>>(it: I) -> Vec<Pair> {
    it.collect()
}
#[unsafe(no_mangle)]
pub fn build(state: &State, factor: f64) -> Vec<Pair> {
    selected(state, factor, 0..state.meta.list.len())
}
fn selected(state: &State, factor: f64, range: std::ops::Range<usize>) -> Vec<Pair> {
    let meta = &state.meta;
    let keys = range.map(|i| meta.key(i));
    let skip = &state.skip;
    let it = keys
        .filter(|k| !skip.contains(k))
        .map(|k| state.item(k, &factor));
    collect(it)
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(test))]
fn main() {
    black_box(build as *const ());
    black_box(BTreeMap::<usize, i64>::get::<usize> as *const ());
    black_box(BTreeMap::<usize, i64>::get_mut::<usize> as *const ());
    black_box(BTreeMap::<usize, i64>::entry as *const ());
    black_box(BTreeSet::<usize>::contains::<usize> as *const ());
    black_box(BTreeSet::<usize>::insert as *const ());
}

#[cfg(test)]
mod producer_replay;
#[cfg(test)]
use producer_replay::resolve;
