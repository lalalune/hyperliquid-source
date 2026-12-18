#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::{BTreeMap, VecDeque};
#[cfg(not(plain))]
pub struct Payload(pub Option<Vec<[u64; 3]>>, pub u64);
#[cfg(plain)]
pub struct Payload(pub Vec<[u64; 3]>, pub u64);
type Row = (u64, Payload);
#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(
        BTreeMap::from_iter::<<VecDeque<Row> as IntoIterator>::IntoIter> as *const (),
    );
}
