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
/// Stand-in for the u32 asset of a cancel: 8 bytes, as in the node's row of 16 bytes. The build of the spot state (`ent4`) needs a further
/// user of the writer of the 24-byte list instead.
#[cfg(not(ent4))] type AssetList = List<1, 56>;
#[cfg(ent4)] type AssetList = List<3, 56>;
record! {
    /// One cancel: the order id at offset 0 and the asset at 8, whose writer is a separate function; the asset comes first.
    Cancel { o: Count, a: AssetList, } writes a o
}
