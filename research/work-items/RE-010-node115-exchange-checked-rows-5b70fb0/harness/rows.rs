//! Checked copies of named string maps: node #115 0x5b70fb0 and the loop below it, 0x4fdd470.
//!
//! Independently written. The row type, the clone-then-check pipeline and the size of the error come from the target;
//! names are descriptive and the error's payloads are placeholders.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

mod jem;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// Sorted deque while small, tree when large.
#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub type Row = (String, L1Map<String, String>);

/// 112 bytes, 16-byte alignment, tags up to 0x1a1, so that `Ok` is 0x1a2.
#[repr(u16)]
pub enum Error {
    Text(String) = 0,
    Texts(String, Vec<String>) = 1,
    Wide(u128) = 2,
    Boxed(Box<dyn core::any::Any>) = 0x3d,
    Lists(Vec<Vec<String>>) = 0x40,
    Large(u64, [u64; 12]) = 0x41,
    Last = 0x1a1,
}

unsafe extern "Rust" {
    /// Declared only: the row check of another crate (0x44c2df0).
    safe fn check(row: Row) -> Result<Row, Error>;
}

/// Copy every row, check it, and stop at the first error.
#[inline(never)]
pub fn checked_rows(rows: &[Row]) -> Result<Vec<Row>, Error> {
    rows.iter().cloned().map(|(name, fields)| check((name, fields))).collect()
}

// Further owners of the row and the error, which keep their drops out of line as in the node.
#[inline(never)]
pub fn drop_rows(rows: Vec<Row>) {
    drop(rows)
}
#[inline(never)]
pub fn drop_row(row: Box<Row>) {
    drop(row)
}
#[inline(never)]
pub fn drop_errors(errors: Vec<Error>) {
    drop(errors)
}
#[inline(never)]
pub fn drop_error(error: Box<Error>) {
    drop(error)
}

#[inline(never)]
pub fn copy_deque(fields: &VecDeque<(String, String)>) -> VecDeque<(String, String)> {
    fields.clone()
}
#[inline(never)]
pub fn copy_tree(fields: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    fields.clone()
}

fn main() {
    black_box((copy_deque as fn(&_) -> _, copy_tree as fn(&_) -> _));
    black_box(checked_rows as fn(&[Row]) -> Result<Vec<Row>, Error>);
    black_box((drop_rows as fn(_), drop_row as fn(_), drop_errors as fn(_), drop_error as fn(_)));
}
