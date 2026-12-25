//! Row value that the node converts from another serde form.
#![forbid(unsafe_code)]
pub mod margin;
/// Append one row: this crate then holds the growth function of the row vector.
pub fn append(rows: &mut Vec<(alt_state_decode::votes::MarginTableId, margin::MarginTable)>, row: (alt_state_decode::votes::MarginTableId, margin::MarginTable)) { rows.push(row) }
