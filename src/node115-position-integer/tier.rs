#![no_std]
//! Response +0x88 given the stable resolved table at stack +0xd0.
//! Other position processing and the final asset checks must succeed.
use node115_margin_range::Ring;
use node115_margin_tree_range::Tree;
use selection::Selected;

pub enum Table<'a> {
    Flat(Ring<'a>),
    Tree(&'a Tree),
}

/// None denotes the earlier mark/product diagnostic, never an empty range.
pub fn response_byte(position: &Selected, table: Table<'_>) -> Option<u8> {
    let mark = i64::try_from(position.mark).ok()?;
    let exposure = position.size.get().checked_mul(mark)?.unsigned_abs();
    // Unbounded and Included(MAX) select the same prefix of u64 keys.
    let end = if exposure >= i64::MAX as u64 {
        u64::MAX
    } else {
        exposure
    };
    let byte = match table {
        Table::Flat(rows) => rows.through(end).selected.map(|row| row.divisor),
        Table::Tree(tree) => tree.last_inclusive(end).map(|row| row.value[24]),
    };
    Some(byte.unwrap_or(50))
}
