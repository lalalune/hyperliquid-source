//! The #115 margin account lookup shared by 0x0802 and 0x080f.
use super::{
    margin_rows::MarginAccount, vault_account::AccountRows, vault_lockup::SnapshotError,
    vault_reserve::account_with_reserves,
};

/// One 0x98-byte account entry with its position collection already resolved.
pub struct MarginEntry<'a> {
    pub row: &'a [u8; 152],
    pub positions: &'a [[u8; 72]],
}

/// A single dex snapshot with unique account addresses.
pub struct MarginBook<'a> {
    pub accounts: &'a [MarginEntry<'a>],
    pub prices: &'a [[u8; 96]],
}

impl MarginBook<'_> {
    /// Resolve by the 20 bytes compared at 0x4716c06 and 0x3ee67d7.
    /// A linear scan substitutes for the native multi-entry hash index.
    /// Requires valid positions and prices as in MarginAccount::initial_summary.
    pub fn summary(&self, address: &[u8; 20]) -> (i64, u64, u64, i64) {
        let Some(entry) = self.accounts.iter().find(|e| e.row[128..148] == *address) else {
            // The lazy default at 0x44e9f40 has zero balance and no positions.
            return (0, 0, 0, 0);
        };
        MarginAccount {
            balance: i64::from_le_bytes(entry.row[72..80].try_into().unwrap()),
            positions: entry.positions,
        }
        .initial_summary(self.prices)
    }

    /// Signed input to follower equity at 0x44a9430. Supply the spot and
    /// lending collections resolved for this same address and snapshot.
    pub fn vault_amount(
        &self,
        address: &[u8; 20],
        balances: &AccountRows<'_, 32>,
        positions: &AccountRows<'_, 40>,
        reserves: &AccountRows<'_, 184>,
    ) -> Result<i64, SnapshotError> {
        let base = self.summary(address).0;
        account_with_reserves(base, balances, positions, reserves)
    }
}
