//! Unequal endpoints in the two placement transfer helpers.
pub type Account = [u8; 20];

/// Borrowed projection of a valid node. A leaf has no children and an
/// internal node has one more child than key. Native height is implicit here.
pub struct AccountNode<'a> {
    pub keys: &'a [Account],
    pub children: &'a [AccountNode<'a>],
}

/// Continue towards amount selection, or complete the transfer with zero.
/// The alternate lookup supplies the raw return word of 0x57f8ff0.
/// Call only after begin_transfer returns false.
pub fn account_allows_transfer(
    key: &Account,
    discriminator: u64,
    mut root: Option<&AccountNode<'_>>,
    alternate: impl FnOnce(&Account) -> u64,
    result: &mut [u8; 16],
) -> bool {
    if discriminator != 1 << 63 {
        if alternate(key) != 0 {
            return true;
        }
    } else {
        loop {
            let Some(node) = root else {
                return true;
            };
            let slot = node.keys.partition_point(|k| k < key);
            if node.keys.get(slot) == Some(key) {
                break;
            }
            root = node.children.get(slot);
        }
    }
    result[8..].fill(0);
    result[..2].copy_from_slice(&0x1a2_u16.to_le_bytes());
    false
}

/// Projected outcomes at 0x55806e0. A bounds failure leaves the normal
/// return path. Other failures return 0x17d with distinct text.
#[derive(Debug, PartialEq, Eq)]
pub enum MovementFailure {
    Bounds,
    TokenMismatch,
    ToSpot(u16),
    FromSpot(u16),
}

/// After the account gate and the amount calculation at 0x5588940.
/// Arguments to apply are row index, direction (true for to_spot), amount.
/// The caller supplies a single account and state through the callbacks.
/// Read the row token at each leg, since the first call can change state.
pub fn move_selected_amount(
    available: u64,
    cap: [u64; 2],
    token: u64,
    source: Option<u64>,
    destination: Option<u64>,
    mut row_token: impl FnMut(u64) -> Option<u64>,
    mut apply: impl FnMut(u64, bool, u64) -> u16,
) -> Result<u64, MovementFailure> {
    use MovementFailure::*;
    let amount = if cap[0] & 1 != 0 {
        available.min(cap[1])
    } else {
        available
    };
    if amount == 0 {
        return Ok(0);
    }
    for (endpoint, to_spot) in [(source, true), (destination, false)] {
        let Some(index) = endpoint else { continue };
        if row_token(index).ok_or(Bounds)? != token {
            return Err(TokenMismatch);
        }
        let status = apply(index, to_spot, amount);
        if status != 0x1a2 {
            if to_spot {
                return Err(ToSpot(status));
            }
            // 0x54e11c0 consumes any restoration error locally. Only
            // the destination error is formatted by the outer function.
            if let Some(original) = source {
                let _ = apply(original, false, amount);
            }
            return Err(FromSpot(status));
        }
    }
    Ok(amount)
}
