// MIT. Compile-only instance for conversion from a ring iterator to an ordered tree.
#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::{BTreeMap, VecDeque};

#[cfg(not(plain))]
type Value = Option<[u64; 3]>;
#[cfg(plain)]
type Value = [u64; 4];
type Deque = VecDeque<(u64, Value)>;
type Tree = BTreeMap<u64, Value>;
const _: () = assert!(size_of::<(u64, Value)>() == 40);

#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(Tree::from_iter::<<Deque as IntoIterator>::IntoIter> as *const ());
}
