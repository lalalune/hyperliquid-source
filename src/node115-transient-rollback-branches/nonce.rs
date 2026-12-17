//! #115 0x5be3400 nonce-aware callback for the journal owner at 0x29710e0.
use node115_transient_rollback_branches::{
    Address,
    rehash::reserve::frame::{Account, AccountFault, revert_account},
};

/// Additional field at value +104 for callers that retain the nonce.
pub struct NonceAccount {
    pub account: Account,
    pub nonce: u64,
}

/// Callback for JournalImage::revert with unique resolved accounts.
/// Keep the original balance/flag projection usable without a fake nonce.
pub fn revert_with_nonce<const N: usize>(
    accounts: &mut [NonceAccount; N],
    row: &[u8; 88],
    modern: bool,
) -> Result<(), AccountFault> {
    if !matches!(row[0], 5..=7) {
        let mut refs = accounts.each_mut().map(|a| &mut a.account);
        return revert_account(&mut refs, row, modern);
    }
    let key: Address = row[1..21].try_into().unwrap();
    let entry = accounts
        .iter_mut()
        .find(|a| a.account.address == key)
        .ok_or(AccountFault::Missing(key))?;
    match row[0] {
        5 => entry.nonce = u64::from_le_bytes(row[24..32].try_into().unwrap()),
        6 => entry.nonce = entry.nonce.saturating_sub(1),
        _ => {
            // 0x5be3646 uses the entire byte, even outside the boolean domain.
            entry.account.flags &= row[21] ^ 0x7f;
            entry.nonce = 0;
        }
    }
    Ok(())
}
