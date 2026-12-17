// Independently authored MIT logical projection; not an integrated adapter.
#[path = "../../../src/node115-storage-key-builder/lib.rs"]
mod suffix;
use suffix::{storage_key_suffix, ADDRESS_BYTES, STORAGE_KEY_SUFFIX_BYTES};

/// Full key for the kind-28 EVM storage table constructed by node #115.
///
/// The constructor selects `Es`, and its third 0x908-byte wrapper places
/// the prefix at group offset 0x1230, used by the storage-read adapter.
/// The proof follows the tag-1 checkpoint-wrapper path and normal returns.
/// It does not
/// establish the provenance of arbitrary runtime descriptors. Allocation,
/// backend lookup, and native ABI are outside this fixed-size projection.
pub fn evm_state_storage_key(
    address: &[u8; ADDRESS_BYTES],
    limbs: [u64; 4],
) -> [u8; 2 + STORAGE_KEY_SUFFIX_BYTES] {
    let mut key = [0; 2 + STORAGE_KEY_SUFFIX_BYTES];
    key[..2].copy_from_slice(b"Es");
    key[2..].copy_from_slice(&storage_key_suffix(address, limbs));
    key
}

