//! Callers that keep the functions and the map operations alive in units of their own. Build devices, not node code.
use super::reserve::*;
use super::user_state::*;
use bv_base::l1_map::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;
#[inline(never)]
fn into_rows(m: BTreeMap<u64, Position>) -> Vec<(u64, Position)> {
    m.into_iter().collect()
}
#[inline(never)]
fn from_rows(m: Vec<(u64, Position)>) -> BTreeMap<u64, Position> {
    m.into_iter().collect()
}
#[inline(never)]
fn look(r: &Reserves, a: u64, b: u64) -> u64 {
    r.map.get(&a).map_or(1, |x| x.price.get())
        ^ r.map.get(&b).map_or(2, |x| x.w30.map_or(0, |v| v.get()))
}
#[inline(never)]
fn enter(m: &mut L1Map<u64, Position>, k: u64) {
    m.entry(k).or_default().borrow.shares.0 = 1;
}
#[inline(never)]
fn drop_user(u: UserBole) {
    black_box(&u);
}
#[inline(never)]
fn drop_two(u: UserBole, v: UserBole) {
    black_box((&u, &v));
}
#[inline(never)]
pub fn keep() {
    black_box((
        one as *const (),
        two as *const (),
        into_rows as *const (),
        from_rows as *const (),
        look as *const (),
        enter as *const (),
    ));
    black_box((
        drop_user as *const (),
        drop_two as *const (),
        super::change::change as *const (),
    ));
}
