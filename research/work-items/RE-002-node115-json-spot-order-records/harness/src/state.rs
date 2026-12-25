//! The row of a cancel action as the node's second code region writes it, and the newtypes that the optional users write.
use crate::parts::*;
use crate::record;
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Day(pub chrono::NaiveDate);
#[derive(Serialize, Clone, Copy)]
pub struct Count(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Px(pub u64);
#[derive(Serialize, Clone, Copy)]
pub struct Sz(pub u64);
record! {
    /// One cancel: the order id at offset 0 and the asset at 8, whose writer is a separate function; the asset comes first.
    Cancel { o: Count, a: List<3, 56>, } writes a o
}
