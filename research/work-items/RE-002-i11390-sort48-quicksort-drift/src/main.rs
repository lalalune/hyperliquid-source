//! RE-002 #11390 (project-authored, MIT):
//! Second crate instantiating stable sort over s48lib::K under ThinLTO so cross-crate
//! calls to quicksort go through the GOT as in node #115.
use s48lib::{sort_a, K};

#[inline(never)]
pub fn sort_b(v: &mut [K]) {
    v.sort();
}

fn main() {
    let mut v: Vec<K> = std::hint::black_box(Vec::new());
    sort_a(&mut v);
    sort_b(&mut v);
}
