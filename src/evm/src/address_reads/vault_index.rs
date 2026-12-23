//! Node #115, 0x4553090, called from the deque arm of 0x0802.
use std::collections::VecDeque;

/// Key at +0, opaque padding at +20 and vault payload at +24.
pub type VaultEntry = [u8; 208];

/// Rows must be sorted by the first twenty bytes in logical deque order.
/// Both the hit and insertion index are relative to the head.
pub fn vault_index(rows: &VecDeque<VaultEntry>, key: &[u8; 20]) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.first_chunk::<20>().unwrap().cmp(key))
}
