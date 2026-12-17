#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU32;

type Key = ([u8; 20], u64, ());
type Value = (NonZeroU32, u32, u32);
type Row = (Key, Value);

#[inline(never)]
pub fn promote(rows: VecDeque<Row>) -> BTreeMap<Key, Value> {
    BTreeMap::from_iter(rows)
}
pub mod extra {
    use super::*;

    #[inline(never)]
    pub fn linearize(rows: VecDeque<Row>) -> Vec<Row> {
        rows.into_iter().collect()
    }
}
