// MIT. Compile-only layout probe.
#![allow(dead_code)]
include!("allocator.rs");
mod l1map;
type Tree = std::collections::BTreeMap<crate::KeyKind, Vec<u64>>;
#[unsafe(no_mangle)]
pub fn replace(t: &mut Tree, k: crate::KeyKind, v: Vec<u64>) -> Option<Vec<u64>> {
    t.insert(k, v)
}
#[unsafe(no_mangle)]
pub fn erase(t: &mut Tree, k: crate::KeyKind) -> Option<Vec<u64>> {
    t.remove(&k)
}
#[unsafe(no_mangle)]
pub fn modify(t: &mut Tree, k: crate::KeyKind) -> Option<&mut Vec<u64>> {
    t.get_mut(&k)
}
#[unsafe(no_mangle)]
pub fn direct(t: &mut Tree, k: crate::KeyKind) -> &mut Vec<u64> {
    t.entry(k).or_default()
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum KeyKind {
    With(std::cmp::Reverse<bool>),
    Empty,
}
