use node115_abci::lt_hash::{
    LtHashes,
    contract::{ContractCode, ContractWrite},
};

#[test]
fn hashes_the_logical_prefix_and_skips_writes_when_only_padding_changes() {
    let key = core::array::from_fn(|i| i as u8);
    let vectors = include_str!(
        "../../../research/work-items/RE-011-node115-contract-checkpoint-code/xof.hex"
    )
    .lines()
    .map(|s| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>()
    })
    .collect::<Vec<_>>();
    let mut hashes = LtHashes::new();
    let backing = [0x60, 0x80, 0, 0xaa];
    assert!(ContractCode::from_backing(&backing, 5).is_none());
    let mut old = None;
    for (index, len) in [0, 2, 3].into_iter().enumerate() {
        let code = ContractCode::from_backing(&backing, len).unwrap();
        assert_eq!(
            hashes.update_contract_code(&key, old, code),
            ContractWrite::Store
        );
        assert_eq!(hashes.contracts_hash.hash.as_slice(), vectors[index]);
        assert_eq!(
            (
                hashes.contracts_hash.n_elements,
                hashes.contracts_hash.n_bytes
            ),
            (1, 32 + len as u64)
        );
        old = Some(code);
    }
    let mut changed_padding = backing;
    changed_padding[3] ^= 0xff;
    // Even deliberately low counters must remain intact when the call is skipped.
    hashes.contracts_hash.n_elements = 0;
    hashes.contracts_hash.n_bytes = 0;
    let before = hashes.clone();
    let same = ContractCode::from_backing(&changed_padding, 3).unwrap();
    assert_eq!(
        hashes.update_contract_code(&key, old, same),
        ContractWrite::Unchanged
    );
    assert_eq!(hashes, before);
    assert_eq!(hashes.accounts_hash, Default::default());
    assert_eq!(hashes.storage_hash, Default::default());
}
