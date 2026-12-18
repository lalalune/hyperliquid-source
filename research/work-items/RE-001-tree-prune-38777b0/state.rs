// MIT. Static comparison only. Keep the iterator and shared removal code visible.
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

use std::{collections::BTreeMap, hint::black_box};

type Tree = BTreeMap<u64, [u64; 3]>;

fn pin<I: Iterator>(_: &I) {
    black_box(I::next as *const ());
}

pub fn retain(m: &mut Tree) {
    let mut keep = |_: &u64, v: &mut [u64; 3]| {
        v[0] != 0 || v[if cfg!(tail) { 2 } else { 1 }] != 0
    };
    let f = &mut keep;
    let mut it = m.extract_if(.., move |k, v| !f(k, v));
    pin(&it);
    while it.next().is_some() {}
}

fn main() {
    black_box(Tree::remove_entry::<u64> as *const ());
    black_box(retain as *const ());
}
