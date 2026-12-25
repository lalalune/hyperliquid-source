//! Spot account selection in #115 vault valuation (0x44a94ca).
use super::{vault_account::AccountRows, vault_lockup::SnapshotError, vault_valuation::MarginBook};
use std::collections::VecDeque;

/// A 0x70-byte spot entry with the collection at its start already resolved.
pub struct SpotEntry<'a> {
    pub row: &'a [u8; 112],
    pub balances: AccountRows<'a, 32>,
}

impl MarginBook<'_> {
    /// Requires unique addresses and a consistent snapshot. A scan replaces
    /// the native multi-entry index. Positions still belong to this address.
    pub fn with_spot(
        &self,
        address: &[u8; 20],
        spot: &[SpotEntry<'_>],
        positions: &AccountRows<'_, 40>,
        reserves: &AccountRows<'_, 184>,
    ) -> Result<i64, SnapshotError> {
        // The initializer at 0x3d25c00 supplies an empty deque on miss.
        let empty = AccountRows::Deque(&VecDeque::new());
        let balances = spot
            .iter()
            .find(|entry| entry.row[88..108] == *address)
            .map_or(&empty, |entry| &entry.balances);
        self.vault_amount(address, balances, positions, reserves)
    }
}
