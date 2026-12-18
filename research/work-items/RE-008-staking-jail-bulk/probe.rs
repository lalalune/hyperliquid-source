#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct CSigner([u8; 20]);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Round(u64);
type Signers = BTreeSet<CSigner>;
#[unsafe(no_mangle)]
pub fn by_round(rows: Vec<(Round, Signers)>) -> BTreeMap<Round, Signers> {
    rows.into_iter().collect()
}
#[unsafe(no_mangle)]
pub fn split(rows: &mut BTreeMap<Round, Signers>, k: &Round) -> BTreeMap<Round, Signers> {
    rows.split_off(k)
}
#[unsafe(no_mangle)]
pub fn drain(signers: Signers) -> Vec<CSigner> {
    signers.into_iter().collect()
}
#[unsafe(no_mangle)]
pub fn walk(rows: BTreeMap<Round, Signers>) {
    for row in rows {
        std::hint::black_box(row);
    }
}
#[unsafe(no_mangle)]
pub fn walk_set(s: Signers) {
    for v in s {
        std::hint::black_box(v);
    }
}
#[unsafe(no_mangle)]
pub fn release(rows: Vec<(Round, Signers)>) {
    drop(rows)
}
