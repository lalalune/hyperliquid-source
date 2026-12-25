// SPDX-License-Identifier: MIT
use rev_flag::*;
use std::hint::black_box;
fn main() {
    let mut t: Tree = black_box(Tree::new());
    let k: K = black_box(std::cmp::Reverse(Kind::With(true)));
    black_box(insert(&mut t, k, Vec::new()));
    black_box(get(&t, &k).is_some());
    black_box(direct(&mut t, k).len());
    black_box(remove(&mut t, &k));
}
