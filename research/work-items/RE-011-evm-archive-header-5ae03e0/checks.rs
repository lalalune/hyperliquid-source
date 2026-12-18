#[test]
fn quantities() {
    for (words, digits) in [
        ([0; 4], "0".to_string()),
        ([0, 1, 0, 0], "10000000000000000".to_string()),
        ([u64::MAX; 4], "f".repeat(64)),
    ] {
        assert_eq!(serde_json::to_string(&U256(words)).unwrap(), format!("\"0x{digits}\""));
    }
}

#[test]
fn optional_header_fields() {
    let mut h = Header {
        parent_hash: Hex([0; 32]),
        ommers_hash: Hex([1; 32]),
        beneficiary: H160([2; 20]),
        state_root: Hex([3; 32]),
        transactions_root: Hex([4; 32]),
        receipts_root: Hex([5; 32]),
        logs_bloom: Hex([6; 256]),
        difficulty: U256([0; 4]),
        number: u64::MAX,
        gas_limit: 1,
        gas_used: 0,
        timestamp: 0,
        extra_data: Data(std::num::NonZeroUsize::MIN, &[0, 255], std::cell::Cell::new(0)),
        mix_hash: Hex([7; 32]),
        nonce: Hex([0; 8]),
        base_fee_per_gas: None,
        withdrawals_root: None,
        blob_gas_used: None,
        excess_blob_gas: None,
        parent_beacon_block_root: None,
        requests_hash: None,
        block_access_list_hash: None,
        slot_number: None,
    };
    assert_eq!(size_of::<Header>(), 768);
    assert_eq!(std::mem::offset_of!(Header, parent_hash), 0x60);
    assert_eq!(std::mem::offset_of!(Header, withdrawals_root), 0x27c);
    let order = "parentHash sha3Uncles miner stateRoot transactionsRoot receiptsRoot logsBloom difficulty number gasLimit gasUsed timestamp extraData mixHash nonce baseFeePerGas withdrawalsRoot blobGasUsed excessBlobGas parentBeaconBlockRoot requestsHash blockAccessListHash slotNumber";
    for count in [15, 23] {
        let mut out = Vec::new();
        serde_json::to_writer_pretty(Buf(&mut out), &h).unwrap();
        assert_eq!(out, serde_json::to_vec_pretty(&h).unwrap());
        let text = String::from_utf8(out).unwrap();
        let names: Vec<_> = text.lines().filter_map(|line| line.split('"').nth(1)).collect();
        assert_eq!(names, order.split_whitespace().take(count).collect::<Vec<_>>());
        assert!(text.contains("\"extraData\": \"0x00ff\""));
        assert!(text.contains("\"number\": \"0xffffffffffffffff\""));
        if count == 23 {
            assert!(text.contains("\"slotNumber\": \"0x0\""));
        }
        h.base_fee_per_gas = Some(0);
        h.withdrawals_root = Some(Hex([0; 32]));
        h.blob_gas_used = Some(1);
        h.excess_blob_gas = Some(2);
        h.parent_beacon_block_root = Some(Hex([1; 32]));
        h.requests_hash = Some(Hex([2; 32]));
        h.block_access_list_hash = Some(Hex([3; 32]));
        h.slot_number = Some(0);
    }
}
