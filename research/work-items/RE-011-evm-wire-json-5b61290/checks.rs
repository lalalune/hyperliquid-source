#[test]
fn legacy_presence_and_destination() {
    for chain_id in [None, Some(0), Some(u64::MAX)] {
        for call in [false, true] {
            let wire = TransactionWire::Legacy(TxLegacyWire {
                chain_id,
                nonce: 0,
                gas_price: 1u128 << 64,
                gas_limit: u64::MAX,
                to: if call {
                    TxKind::Call(H160([0xab; 20]))
                } else {
                    TxKind::Create
                },
                value: U256([0; 4]),
                input: Data(
                    std::num::NonZeroUsize::MIN,
                    &[0, 255],
                    std::cell::Cell::new(0),
                ),
            });
            let id = chain_id
                .map(|n| format!(r#""chainId":"{n:#x}","#))
                .unwrap_or_default();
            let dest = if call {
                format!(r#""0x{}""#, "ab".repeat(20))
            } else {
                "null".to_owned()
            };
            let expected = format!(
                r#"{{"Legacy":{{{id}"nonce":"0x0","gasPrice":"0x10000000000000000","gas":"0xffffffffffffffff","to":{dest},"value":"0x0","input":"0x00ff"}}}}"#
            );
            assert_eq!(serde_json::to_string(&wire).unwrap(), expected);
            let pretty = serde_json::to_string_pretty(&wire).unwrap();
            assert_eq!(pretty.split_whitespace().collect::<String>(), expected);
        }
    }
}

#[test]
fn eip4844_order_and_width() {
    let wire = TransactionWire::Eip4844(TxEip4844Wire {
        chain_id: 1,
        nonce: 2,
        gas_limit: 3,
        max_fee_per_gas: 4,
        max_priority_fee_per_gas: 5,
        to: H160([0; 20]),
        value: U256([6, 0, 0, 0]),
        access_list: AccessList::default(),
        blob_versioned_hashes: vec![],
        max_fee_per_blob_gas: u128::MAX,
        input: Data(std::num::NonZeroUsize::MIN, &[], std::cell::Cell::new(0)),
    });
    let compact = serde_json::to_string(&wire).unwrap();
    assert_eq!(
        compact,
        r#"{"Eip4844":{"chainId":"0x1","nonce":"0x2","gas":"0x3","maxFeePerGas":"0x4","maxPriorityFeePerGas":"0x5","to":"0x0000000000000000000000000000000000000000","value":"0x6","accessList":[],"blobVersionedHashes":[],"maxFeePerBlobGas":"0xffffffffffffffffffffffffffffffff","input":"0x"}}"#
    );
    let pretty = serde_json::to_string_pretty(&wire).unwrap();
    assert_eq!(pretty.split_whitespace().collect::<String>(), compact);
}
