#[path = "../tree_history.rs"]
mod tree_history;

use std::cell::Cell;
use tree_history::{InvalidHistory, last_key};

#[test]
fn last_key_rejects_height_above_64_without_resolving() {
    let mut header = [0u8; 32];
    header[0..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
    header[8..16].copy_from_slice(&8u64.to_le_bytes());
    header[16..24].copy_from_slice(&65u64.to_le_bytes());
    header[24..32].copy_from_slice(&1u64.to_le_bytes());

    let mut node = [0u8; 0x388];
    node[0x37a..0x37c].copy_from_slice(&0u16.to_le_bytes());
    node[0x380..0x388].copy_from_slice(&8u64.to_le_bytes());

    let calls = Cell::new(0usize);
    let res = last_key(&header, |_| {
        calls.set(calls.get() + 1);
        Some(node.as_slice())
    });
    assert_eq!(res, Err(InvalidHistory::Bounds));
    assert_eq!(calls.get(), 0);
}
