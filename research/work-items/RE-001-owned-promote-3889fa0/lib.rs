// MIT. Compare ordering and representation independently for 56-byte rows.
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::{BTreeMap, VecDeque};

#[cfg(text)]
type Key = String;
#[cfg(bytes)]
type Key = Vec<u8>;
#[cfg(descending)]
type Key = std::cmp::Reverse<String>;

type Value = (u64, u64, std::num::NonZeroU32, [u32; 3]);
type Row = (Key, Value);
type Rows = <VecDeque<Row> as IntoIterator>::IntoIter;
const _: () = assert!(size_of::<Row>() == 56);

#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(Vec::from_iter::<Rows> as *const ());
    std::hint::black_box(BTreeMap::from_iter::<Rows> as *const ());
}
