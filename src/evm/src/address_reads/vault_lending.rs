//! Address lookup in the lending collection at +0x88 (#115, 0x369a210).
use super::{
    vault_account::AccountRows, vault_lockup::SnapshotError, vault_spot::SpotEntry,
    vault_valuation::MarginBook,
};
use std::collections::VecDeque;

/// Return the 56-byte value starting with the position collection.
/// Requires strictly increasing 20-byte keys in logical iteration order.
pub fn lending_user<'a>(
    users: &AccountRows<'a, 80>,
    address: &[u8; 20],
) -> Result<Option<&'a [u8; 56]>, SnapshotError> {
    let (mut id, mut height, nodes) = match *users {
        AccountRows::Deque(rows) => {
            return Ok(rows
                .binary_search_by(|row| row[..20].cmp(address))
                .ok()
                .map(|i| rows[i][24..].try_into().unwrap()));
        }
        AccountRows::Tree {
            root,
            height,
            nodes,
        } => (root, height, nodes),
    };
    if id == 0 {
        return Ok(None);
    }
    for _ in 0..nodes.len() {
        let bad = SnapshotError::InvalidNode(id);
        let Some(&node) = nodes.get(&id) else {
            return Err(bad);
        };
        if id == 0 || node.len() < 0x350 {
            return Err(bad);
        }
        let count = u16::from_le_bytes([node[0x34e], node[0x34f]]) as usize;
        if count > 11 {
            return Err(bad);
        }
        let keys = &node[0x270..0x270 + 20 * count];
        let mut slot = 0;
        for key in keys.chunks_exact(20) {
            match key.cmp(address) {
                std::cmp::Ordering::Greater => break,
                std::cmp::Ordering::Equal => {
                    let start = 8 + 56 * slot;
                    return Ok(Some(node[start..start + 56].try_into().unwrap()));
                }
                std::cmp::Ordering::Less => slot += 1,
            }
        }
        if height == 0 {
            return Ok(None);
        }
        let edge = 0x350 + 8 * slot;
        let bytes = node.get(edge..edge + 8).ok_or(bad)?;
        id = u64::from_le_bytes(bytes.try_into().unwrap());
        height -= 1;
    }
    Err(SnapshotError::InvalidNode(id))
}

impl MarginBook<'_> {
    /// Resolve all three accounts for the same address in one immutable snapshot.
    /// The resolver supplies the selected user's nested position storage.
    /// Snapshot validation errors are local and have no native ordering contract.
    pub fn vault_amount_from_books<'a>(
        &self,
        address: &[u8; 20],
        spot: &[SpotEntry<'_>],
        users: &AccountRows<'_, 80>,
        reserves: &AccountRows<'_, 184>,
        resolve: impl FnOnce(&[u8; 56]) -> Result<AccountRows<'a, 40>, SnapshotError>,
    ) -> Result<i64, SnapshotError> {
        let empty = VecDeque::new();
        let positions = match lending_user(users, address)? {
            Some(user) => resolve(user)?,
            // 0x3714110 initializes an empty deque at the start of the default.
            None => AccountRows::Deque(&empty),
        };
        self.with_spot(address, spot, &positions, reserves)
    }
}
