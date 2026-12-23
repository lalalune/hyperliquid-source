//! Node #115, 0x45578e0, called from the user lookup in 0x0802 at 0x44aceb2.
use std::collections::VecDeque;

/// Key at +0, opaque padding at +20 and user value at +24.
pub type VaultUserEntry = [u8; 72];

/// Rows must be sorted by the first twenty bytes in logical deque order.
/// Both the hit and insertion index are relative to the head.
pub fn vault_user_index(rows: &VecDeque<VaultUserEntry>, key: &[u8; 20]) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.first_chunk::<20>().unwrap().cmp(key))
}
