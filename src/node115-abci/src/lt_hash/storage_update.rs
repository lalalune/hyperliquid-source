//! Observed checkpoint storage-lane effects for a successful key lookup and update.
use super::LtHash;
use node115_storage_key_builder::storage_key_suffix;

/// Both slot and value are in native source order (least-significant limb/byte first).
pub fn storage_element(address: &[u8; 20], slot: [u64; 4], value: &[u8; 32]) -> [u8; 84] {
    let mut bytes = [0; 84];
    bytes[..52].copy_from_slice(&storage_key_suffix(address, slot));
    for (dst, src) in bytes[52..].iter_mut().zip(value.iter().rev()) {
        *dst = *src;
    }
    bytes
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum StorageEffect {
    Unchanged,
    StoreValue,
}
impl LtHash {
    /// Updates the storage lane and returns whether the native caller reaches the store.
    /// The caller supplies the ordinary previous lookup outcome. This method performs no I/O.
    pub fn update_storage_slot(
        &mut self,
        address: &[u8; 20],
        slot: [u64; 4],
        previous: Option<&[u8; 32]>,
        new: &[u8; 32],
    ) -> StorageEffect {
        if previous == Some(new) {
            return StorageEffect::Unchanged;
        }
        let previous = previous.map(|value| storage_element(address, slot, value));
        self.replace(
            previous.as_ref().map(|element| element.as_slice()),
            &storage_element(address, slot, new),
        );
        StorageEffect::StoreValue
    }
}
