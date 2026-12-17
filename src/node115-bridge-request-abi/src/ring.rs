extern crate alloc;

use self::alloc::collections::VecDeque;

/// Initialized native row, with the auxiliary tail kept opaque.
pub type WithdrawalRow = ([u8; 32], [u64; 9]);

/// Logical position in a sorted withdrawal ring at #115 VA 0x45521d0.
/// A miss returns the insertion position, including the one-past-end case.
#[inline(never)]
pub fn withdrawal_position(rows: &VecDeque<WithdrawalRow>, key: &[u8; 32]) -> Result<usize, usize> {
    rows.binary_search_by(|row| row.0.cmp(key))
}
