#[path = "../../../../src/node115-checkpoint-discovery/src/lib.rs"]
pub mod discovery;

// Keep both layout arguments live in the shared allocator helper.
pub fn other_layout(rows: &mut Vec<[u8; 7]>, row: [u8; 7]) {
    rows.push(row)
}
