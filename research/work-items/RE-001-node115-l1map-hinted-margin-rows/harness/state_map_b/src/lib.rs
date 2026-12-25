#![forbid(unsafe_code)]
//! Second crate copy of the sorted map; rows are preallocated by a function of another module.
//! Sorted map of the state machine: a ring of up to 64 rows, a B-tree above that.
mod map;
mod read;
mod prealloc;
pub use map::L1Map;
