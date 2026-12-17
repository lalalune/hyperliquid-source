//! Adapter ownership reconstruction for the #115 compiler comparison.
extern crate alloc;
use alloc::vec::Vec;

/// Field order observed at the storage read adapter boundary on x86-64.
#[repr(C)]
pub struct SlotKey {
    pub limbs: [u64; 4],
    pub address: [u8; 20],
}

/// Reproduce the adapter's two owned temporaries. On unwind during suffix
/// construction only the prefix is live. During concat both parts are live.
/// Use build_storage_key when only the returned bytes matter.
#[inline(never)]
#[allow(clippy::ptr_arg)] // The adapter receives a Vec descriptor, including capacity.
pub fn encode_storage_key(prefix: &Vec<u8>, key: &SlotKey) -> Vec<u8> {
    let owned = prefix.as_slice().to_vec();
    let mut suffix = [0u8; 52];
    suffix[..20].copy_from_slice(&key.address);
    for (word, limb) in suffix[20..].chunks_exact_mut(8).zip(key.limbs.iter().rev()) {
        word.copy_from_slice(&limb.to_be_bytes());
    }
    [owned, suffix.to_vec()].concat()
}
