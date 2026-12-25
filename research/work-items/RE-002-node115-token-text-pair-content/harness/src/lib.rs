//! Another buffered record in a lower crate: `RawVec::<Content>::grow_one` and the field list's `grow_one` are then compiled here,
//! as in the node, where the pair writers reach them through the linker's address table.
use serde::Serialize;
#[derive(Serialize)]
pub enum Part { Fields { a: u64, b: String, c: (u8, u8) }, Row(u8, String, u64) }
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Whole { Part(Part) }
#[inline(never)]
pub fn write(v: &Whole) -> Option<Vec<u8>> { serde_json::to_vec(v).ok() }
