#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::{BTreeMap, VecDeque};
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Input(bytes::Bytes, u64);
pub enum Result {
    Ok { gas_used: u64, bytes: bytes::Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}
type Deque = VecDeque<(Input, Result)>;
type Tree = BTreeMap<Input, Result>;
#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(Tree::from_iter::<<Deque as IntoIterator>::IntoIter> as *const ());
}
