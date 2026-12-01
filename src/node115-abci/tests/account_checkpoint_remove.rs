use node115_abci::lt_hash::{LtHash, LtHashes};

#[test]
fn removes_only_the_account_lanes_from_the_materialized_row() {
    let encoded = include_str!(
        "../../../research/work-items/RE-011-node115-account-checkpoint-remove/account-xof.hex"
    )
    .trim();
    let mut original = LtHash::new();
    for (i, byte) in original.hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&encoded[2 * i..2 * i + 2], 16).unwrap();
    }
    original.n_elements = 1;
    original.n_bytes = 92;
    let mut hashes = LtHashes {
        accounts_hash: original.clone(),
        contracts_hash: original.clone(),
        storage_hash: original.clone(),
    };
    let address = core::array::from_fn(|i| i as u8);
    let account = core::array::from_fn(|i| 32 + i as u8);
    let before = hashes.clone();
    assert!(!hashes.remove_checkpoint_account(&address, None));
    assert_eq!(hashes, before);
    assert!(hashes.remove_checkpoint_account(&address, Some(&account)));
    assert_eq!(hashes.accounts_hash, LtHash::new());
    assert_eq!(hashes.contracts_hash, original);
    assert_eq!(hashes.storage_hash, original);
    // Swapping two code-hash bytes selects a different 2,048-byte mask.
    let mut swapped = account;
    swapped.swap(32, 63);
    let mut control = before;
    assert!(control.remove_checkpoint_account(&address, Some(&swapped)));
    assert_ne!(control.accounts_hash.hash, LtHash::new().hash);
}
