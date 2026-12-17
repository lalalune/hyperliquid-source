#![forbid(unsafe_code)]
use std::num::NonZeroU32;

type Key = ([u8; 20], u64, ());
type Value = (NonZeroU32, u32, u32);
type Row = (Key, Value);

#[inline(never)]
pub fn linearize(rows: std::collections::vec_deque::IntoIter<Row>) -> Vec<Row> {
    rows.collect()
}
