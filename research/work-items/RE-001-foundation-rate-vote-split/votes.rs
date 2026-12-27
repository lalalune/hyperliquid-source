#![forbid(unsafe_code)]
use node115_base::time::Sample;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

pub type Vote = (f64, Sample);
pub type Row = (Address, Vote);

// Instantiate the vector allocator in this crate, as for the fixed-window split.
#[inline(never)]
pub fn store_rate(rows: &mut Vec<Row>, row: Row) {
    rows.push(row);
}
