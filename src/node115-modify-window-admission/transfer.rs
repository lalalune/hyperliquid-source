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
