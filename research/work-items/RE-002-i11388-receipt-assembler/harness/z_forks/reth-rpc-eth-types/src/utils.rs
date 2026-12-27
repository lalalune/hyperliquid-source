//! Adapted from reth (crates/rpc/rpc-eth-types/src/utils.rs, MIT OR Apache-2.0): the receipt walk inlined into node #115 at 0x171f931..0x171f9ac.
//! The overflow Location in #115 (0x640eb38) names this path at line 19, column 13.

use super::Receipt;

/// Returns the last visited cumulative gas and the number of logs in the
/// first `tx_index` receipts (fewer if the slice is shorter).
///
/// The addition is checked (overflow checks on), as at 0x171f960/0x171f965;
/// its Location must sit on line 19, column 13, as in the target.
#[inline]
pub fn calculate_gas_used_and_next_log_index(tx_index: u64, all_receipts: &[Receipt]) -> (u64, usize) {
    let mut gas_used = 0;
    let mut next_log_index = 0;

    if tx_index > 0 {
        for receipt in all_receipts.iter().take(tx_index as usize) {
            gas_used = receipt.cumulative_gas_used;
            next_log_index += receipt.logs.len();
        }
    }
    (gas_used, next_log_index)
}
