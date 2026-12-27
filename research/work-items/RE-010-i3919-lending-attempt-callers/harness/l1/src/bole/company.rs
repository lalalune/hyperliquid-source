//! Build device: extra users of the shared generic helpers.
use base::l1_map::L1Map;
use base::*;
use std::collections::BTreeMap;
use std::hint::black_box;

#[inline(never)]
pub fn collect(m: BTreeMap<u64, Position>) -> Vec<(u64, Position)> {
    m.into_iter().collect()
}
#[inline(never)]
pub fn insert(m: &mut L1Map<u64, Position>, k: u64, v: Position) -> bool {
    m.insert(k, v).is_some()
}
#[inline(never)]
pub fn touch(m: &mut L1Map<u64, Position>, k: u64) -> &mut Position {
    m.entry(k + 1).or_default()
}
#[inline(never)]
pub fn dup(m: &UserBole) -> Box<UserBole> {
    Box::new(m.clone())
}
#[inline(never)]
pub fn release(m: UserBole) {
    drop(m)
}
#[inline(never)]
pub fn release_two(m: UserBole, n: UserBole) {
    black_box((&m, &n));
}
#[inline(never)]
pub fn anchor() {
    black_box(release_two as *const ());
    black_box(crate::bole::health::health as *const ());
    black_box((collect as *const (), insert as *const (), touch as *const (), dup as *const (), release as *const ()));
    black_box((company_a as *const (), company_b as *const ()));
}
