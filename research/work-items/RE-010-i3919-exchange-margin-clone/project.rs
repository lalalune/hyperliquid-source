//! MIT. Selection is an opaque boundary. No nominal variant layout claimed.
#![allow(dead_code)]
extern crate base;
use std::collections::{BTreeSet, VecDeque};
#[repr(u64)]
pub enum Tag {
    First,
    Last = 133,
}
pub struct Action(Tag, [u64; 29]);
pub enum Set<T> {
    Small(VecDeque<T>),
    Large(BTreeSet<T>),
}
pub struct Group(Set<[u8; 32]>, Set<[u8; 20]>);
#[inline(never)]
fn select(a: &mut u64, x: Action, b: &u64, c: &u64, d: &u64) -> Option<(Action, Group)> {
    std::hint::black_box((a, x, b, c, d));
    std::hint::black_box(None)
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn project(a: &mut u64, x: Action, b: &u64, c: &u64, d: &u64) -> Option<Action> {
    select(a, x, b, c, d).map(|(action, _)| action)
}

#[unsafe(no_mangle)]
pub fn iter_keys(v: &mut std::collections::btree_set::IntoIter<[u8; 32]>) -> Option<[u8; 32]> {
    v.next()
}

#[unsafe(no_mangle)]
pub fn iter_users(v: &mut std::collections::btree_set::IntoIter<[u8; 20]>) -> Option<[u8; 20]> {
    v.next()
}

#[unsafe(no_mangle)]
pub fn selected(a: &mut u64, x: Action, b: &u64, c: &u64, d: &u64) -> bool {
    project(a, x, b, c, d).is_some()
}
