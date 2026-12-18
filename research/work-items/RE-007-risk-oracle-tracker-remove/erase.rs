// SPDX-License-Identifier: MIT
use std::collections::BTreeMap;
use std::hint::black_box;

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum Special {
    UsdtUsdcPx,
    NativePx,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}

#[derive(PartialOrd, Ord, PartialEq, Eq)]
pub enum ReferenceOracleKey {
    Special(Special),
    Perp(usize, OracleKind),
}

type Value = [u64; 4];
type Map = BTreeMap<ReferenceOracleKey, Value>;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(Map::get::<ReferenceOracleKey> as *const ());
    black_box(Map::get_mut::<ReferenceOracleKey> as *const ());
    black_box(Map::contains_key::<ReferenceOracleKey> as *const ());
    black_box(Map::entry as *const ());
    black_box(Map::remove::<ReferenceOracleKey> as *const ());
}
