//! Zero-key lending contribution in node #115 account valuation.
use super::{
    vault_account::{with_position, AccountRows},
    vault_lockup::SnapshotError,
    vault_quote::{lending_quote, Side},
};

/// The position gate and quote see the same immutable collection.
/// Invalid snapshot references remain distinct from a missing reserve.
pub fn account_with_reserves(
    base: i64,
    balances: &AccountRows<'_, 32>,
    positions: &AccountRows<'_, 40>,
    reserves: &AccountRows<'_, 184>,
) -> Result<i64, SnapshotError> {
    with_position(base, balances, positions, |position| {
        let Some(reserve) = reserves.zero(0x798, 0x7f2, 0x7f8)? else {
            return Ok(0);
        };
        // Deque rows prefix their value with a key. Tree values start at zero.
        let values = |tree: bool| if tree { 0 } else { 8 };
        let r = values(matches!(reserves, AccountRows::Tree { .. }));
        let p = values(matches!(positions, AccountRows::Tree { .. }));
        let word = |row: &[u8], at: usize| u64::from_le_bytes(row[at..at + 8].try_into().unwrap());
        let indices = [word(reserve, r + 0x58), word(reserve, r + 0x78)];
        let scaled = || Some([word(position, p + 8), word(position, p + 0x18)]);
        Ok(lending_quote(Side::SecondFloor, Some(indices), scaled).unwrap_or(0))
    })
}
