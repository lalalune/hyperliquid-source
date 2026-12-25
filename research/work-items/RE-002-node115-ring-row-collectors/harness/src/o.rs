#![allow(dead_code)]
include!("rows.rs");

/// Second element layout for the shared reserve helper: without another user rustc specialises it.
#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> { d.into_iter().collect() }
#[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> { d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect() }

fn main() {
    b(other_tree as fn(_) -> _);
    b(other_words as fn(_) -> _);
    callers::keep();
}
