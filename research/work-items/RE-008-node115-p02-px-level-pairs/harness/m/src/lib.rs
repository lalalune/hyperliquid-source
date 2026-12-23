#![forbid(unsafe_code)]
//! Sorted map of the state machine: a ring of up to 64 rows, a B-tree above that.
mod map;
mod read;
pub use map::L1Map;
