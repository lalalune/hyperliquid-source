// Compile-only layout hypotheses for the two ring collectors.
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::{BTreeMap, VecDeque};

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Address([u8; 20]);

#[cfg(nested)]
type Inner = BTreeMap<Address, ()>;

#[cfg(nested)]
type Row = (Address, (Inner, u64));

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Kind {
    First,
    Second,
    Third,
}

#[cfg(not(reversed))]
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Short(bool),
    Long(u64, Kind),
}

#[cfg(reversed)]
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub enum Key {
    Short(u8),
    Long(u8, u64),
}

#[cfg(tagged)]
type Row = (Key, Option<[u64; 4]>);

const _: () = assert!(size_of::<Row>() == 56);

// Retain a second consumer to expose the inner tree's iterator step.
#[cfg(all(nested, shared))]
#[inline(never)]
pub fn drain(map: Inner, each: fn(Address)) {
    for (key, ()) in map {
        each(key);
    }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    #[cfg(all(nested, shared))]
    {
        std::hint::black_box(drain as *const ());
        std::hint::black_box(std::ptr::drop_in_place::<Inner> as *const ());
    }
    std::hint::black_box(
        BTreeMap::from_iter::<<VecDeque<Row> as IntoIterator>::IntoIter> as *const (),
    );
}
