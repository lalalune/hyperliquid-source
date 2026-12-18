// MIT. Compile-only probe of the two nested clone_subtree instances.
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

use std::{collections::BTreeMap, hint::black_box, ptr::drop_in_place};

#[cfg(not(set))]
type Inner = BTreeMap<u32, ()>;
#[cfg(set)]
type Inner = std::collections::BTreeSet<u32>;

#[cfg(not(bare))]
#[allow(dead_code)]
#[derive(Clone)]
struct Values(Inner);
#[cfg(bare)]
type Values = Inner;

type Outer = BTreeMap<[u8; 20], Values>;
const _: () = assert!(size_of::<Values>() == 24 && align_of::<Values>() == 8);

fn main() {
    black_box(Outer::clone as *const ());
    black_box(drop_in_place::<Outer> as *const ());
}
