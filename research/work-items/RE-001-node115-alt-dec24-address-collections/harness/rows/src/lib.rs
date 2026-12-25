//! `Vec::clone` of a 144-byte row that owns a text.
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Pair(pub u64, pub u64);
#[derive(Clone, Copy)]
pub enum Side {
    A,
    B,
}
/// The field order is the order in which the target copies the fields. Two `Option<f64>` come first in memory, as
/// their tag has more unused values than the capacity of a `String`.
#[derive(Clone)]
pub struct Row {
    pub text: String,
    pub words: [u64; 2],
    pub first: Option<f64>,
    pub second: Option<f64>,
    pub left: Pair,
    pub right: Pair,
    pub number: f64,
    pub side: Side,
    pub tail: [u64; 3],
}
pub fn all(rows: &Vec<Row>) {
    black_box(rows.clone());
}
