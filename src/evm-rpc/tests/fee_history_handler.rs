//! `eth_feeHistory` through the handler, compared with interpreted node #115 cases: body and
//! tail vectors of `RE-011-node115-fee-history-block-entries` and reward vectors of
//! `RE-011-node115-fee-history-reward-emulation` (case names in the comments).
use evm_rpc::fee_history_block::{BaseFeeParams, BaseFeeParamsKind, ForkCondition};
use evm_rpc::{
    DynamicFee, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcReceipt,
    RpcTransaction,
};
use global_constants::ChainName;

fn block(
    number: u64,
    (base, used, limit): (u64, u64, u64),
    blob_gas_used: Option<u64>,
    excess_blob_gas: Option<u64>,
    tx_hashes: Vec<[u8; 32]>,
) -> RpcBlock {
    RpcBlock {
        number,
        hash: [number as u8; 32],
        parent_hash: [number.wrapping_sub(1) as u8; 32],
        timestamp: 1_700_000_000 + number,
        is_big_block: false,
        gas_limit: limit,
        gas_used: used,
        base_fee_per_gas: base,
        blob_gas_used,
        excess_blob_gas,
        tx_hashes,
        system_transactions: Vec::new(),
    }
}

fn transaction(
    hash: [u8; 32],
    number: u64,
    index: u64,
    gas_price: u64,
    cumulative_gas_used: u64,
) -> (RpcTransaction, RpcReceipt) {
    (
        RpcTransaction {
            hash,
            block_hash: [number as u8; 32],
            block_number: number,
            tx_index: index,
            from: [0x11; 20],
            to: Some([0x22; 20]),
            value: 0,
            gas: 21_000,
            gas_price: gas_price.into(),
            nonce: index,
            input: Vec::new(),
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash: hash,
            block_hash: [number as u8; 32],
            block_number: number,
            tx_index: index,
            status: 1,
            gas_used: 0,
            blob_gas_price: None,
            cumulative_gas_used,
            tx_type: 0,
            logs: Vec::new(),
        },
    )
}

fn fee_history(backend: InMemoryEvmRpcBackend, params: &str) -> String {
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let request =
        format!(r#"{{"jsonrpc":"2.0","id":7,"method":"eth_feeHistory","params":{params}}}"#);
    server.handle_http_body(request.as_bytes()).1
}

#[test]
fn per_block_entries_and_next_block_tail_follow_the_native_vectors() {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    // body `zero-limit-used`: ratio 7 / 0 is +infinity, serialized as null.
    backend.insert_block(block(1, (5, 7, 0), None, None, vec![]));
    // body `blob-used-max`.
    backend.insert_block(block(2, (9, 1, 2), Some(0xc0000), None, vec![]));
    // tail `blob-over-target` under (8, 2), the constant kind of every #115 chain spec
    // (`BaseFeeParamsKind::HYPEREVM`, the backend default). Its body entries use the excess of
    // body `excess-10x` (blob fee 0x560a) and the blob gas of `blob-used-max`.
    backend.insert_block(block(
        3,
        (0x64, 0xf, 0x1e),
        Some(0xc0000),
        Some(0x1fd6942),
        vec![],
    ));

    let response = fee_history(backend, r#"["0x3","0x3"]"#);
    let expected = concat!(
        r#"{"baseFeePerGas":["0x5","0x9","0x64","0x64"],"gasUsedRatio":[null,0.5,0.5],"#,
        r#""baseFeePerBlobGas":["0x0","0x0","0x560a","0x60cb"],"#,
        r#""blobGasUsedRatio":[0.0,1.0,1.0],"oldestBlock":"0x1"}"#
    );
    assert!(response.contains(expected), "{response}");
}

#[test]
fn rewards_follow_the_native_reward_window() {
    // reward `rounding-29`: base fee 0, prefix-0 caps 1, 2, 3 and cumulative gas 28, 29, 100.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let hashes = [[0xa1; 32], [0xa2; 32], [0xa3; 32]];
    backend.insert_block(block(1, (0, 100, 200), None, None, hashes.to_vec()));
    for (index, (hash, (price, cumulative))) in hashes
        .into_iter()
        .zip([(1, 28), (2, 29), (3, 100)])
        .enumerate()
    {
        let (tx, receipt) = transaction(hash, 1, index as u64, price, cumulative);
        backend.insert_tx_and_receipt(tx, receipt);
    }

    let response = fee_history(backend, r#"["0x1","latest",[29,58,87]]"#);
    assert!(
        response.contains(r#""reward":[["0x2","0x3","0x3"]]"#),
        "{response}"
    );
}

#[test]
fn rewards_subtract_the_block_base_fee() {
    // reward `ties-21`: base fee 7, 21 prefix-0 caps 0x14 and cumulative gas 1..=21. Every
    // native reward is 0x14 - 7 = 0xd; a reward that ignored the base fee would be 0x14.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let hashes: Vec<[u8; 32]> = (0..21u8).map(|index| [0xb0 + index; 32]).collect();
    backend.insert_block(block(1, (7, 21, 42), None, None, hashes.clone()));
    for (index, hash) in hashes.into_iter().enumerate() {
        let (tx, receipt) = transaction(hash, 1, index as u64, 0x14, index as u64 + 1);
        backend.insert_tx_and_receipt(tx, receipt);
    }

    let response = fee_history(backend, r#"["0x1","latest",[0,33,66,100]]"#);
    assert!(
        response.contains(r#""reward":[["0xd","0xd","0xd","0xd"]]"#),
        "{response}"
    );
}

#[test]
fn rewards_use_dynamic_fee_caps_not_the_legacy_gas_price() {
    // Base fee 7. Legacy tip: 10 - 7 = 3. Dynamic-fee tip:
    // min(5, 20 - 7) = 5; its stored legacy `gas_price` (100) is not its price,
    // as `format_tx_at`/`receipt_price` already treat such rows.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let hashes = [[0xc1; 32], [0xc2; 32]];
    backend.insert_block(block(1, (7, 100, 200), None, None, hashes.to_vec()));
    let (tx, receipt) = transaction(hashes[0], 1, 0, 10, 50);
    backend.insert_tx_and_receipt(tx, receipt);
    let (mut tx, receipt) = transaction(hashes[1], 1, 1, 100, 100);
    tx.dynamic_fee = Some(DynamicFee {
        max_fee_per_gas: 20,
        max_priority_fee_per_gas: 5,
    });
    backend.insert_tx_and_receipt(tx, receipt);

    let response = fee_history(backend, r#"["0x1","latest",[0,100]]"#);
    assert!(
        response.contains(r#""reward":[["0x3","0x5"]]"#),
        "{response}"
    );

    // Priority cap above the headroom: min(9, 11 - 7) = 4, even with a zero
    // legacy `gas_price`.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(1, (7, 100, 200), None, None, vec![hashes[0]]));
    let (mut tx, receipt) = transaction(hashes[0], 1, 0, 0, 100);
    tx.dynamic_fee = Some(DynamicFee {
        max_fee_per_gas: 11,
        max_priority_fee_per_gas: 9,
    });
    backend.insert_tx_and_receipt(tx, receipt);

    let response = fee_history(backend, r#"["0x1","latest",[50]]"#);
    assert!(
        response.contains(r#""reward":[["0x4"]]"#),
        "{response}"
    );
}

/// A variable kind with London (8, 2) at `Timestamp(0)` and Cancun (250, 2) at `cancun_at`.
fn london_then_cancun(cancun_at: u64) -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let params = |den, ela| BaseFeeParams {
        max_change_denominator: den,
        elasticity_multiplier: ela,
    };
    backend.base_fee_params = BaseFeeParamsKind::Variable(vec![
        ("London".to_string(), params(8, 2)),
        ("Cancun".to_string(), params(250, 2)),
    ]);
    backend.fork_conditions = [
        ("London".to_string(), ForkCondition::Timestamp(0)),
        ("Cancun".to_string(), ForkCondition::Timestamp(cancun_at)),
    ]
    .into_iter()
    .collect();
    backend
}

#[test]
fn next_base_fee_uses_the_parameters_active_at_the_last_block() {
    // Lookup `handler-cancun-active` of RE-011-node115-fee-history-base-fee-params: at the last
    // block's timestamp 1_700_000_001 the reverse search selects Cancun's (250, 2). Tail
    // `tail-66` gives 0x3b5dc100 for base fee 1 gwei, gas used 0 and limit 2 under (250, 2).
    // (8, 2), which the first block's timestamp 1_700_000_000 would select, gives 0x342770c0.
    let mut backend = london_then_cancun(1_700_000_001);
    backend.insert_block(block(0, (0x64, 0, 0x1e), None, None, vec![]));
    backend.insert_block(block(1, (0x3b9a_ca00, 0, 2), Some(0), None, vec![]));
    let response = fee_history(backend, r#"["0x2","latest"]"#);
    assert!(
        response.contains(r#""baseFeePerGas":["0x64","0x3b9aca00","0x3b5dc100"]"#),
        "{response}"
    );

    // Lookup `handler-cancun-pending`: Cancun activates one second after the block, so London's
    // (8, 2) applies. Tail `below-target` gives 0x58 under (8, 2); (250, 2) would keep 0x64.
    let mut backend = london_then_cancun(1_700_000_002);
    backend.insert_block(block(1, (0x64, 0, 0x1e), None, None, vec![]));
    let response = fee_history(backend, r#"["0x1","latest"]"#);
    assert!(
        response.contains(r#""baseFeePerGas":["0x64","0x58"]"#),
        "{response}"
    );
}

#[test]
fn next_base_fee_overflow_is_not_a_result() {
    // tail `increase-overflow`: the native next base fee panics at eip1559/helpers.rs:125:13.
    // The response to that panic is not reconstructed; the handler reports an internal error.
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(block(
        1,
        (u64::MAX, u64::MAX, u64::MAX - 1),
        None,
        None,
        vec![],
    ));
    let response = fee_history(backend, r#"["0x1","latest"]"#);
    assert!(response.contains(r#""code":-32603"#), "{response}");
    assert!(!response.contains("baseFeePerGas"), "{response}");
}

#[test]
fn percentile_pairs_gate_weighted_rewards() {
    // Every percentile must lie in 0..=100: a final 101 (or a negative value)
    // is invalid, not clamped to the extreme reward row.
    let request = |values: &str| {
        let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        let hashes = [[1; 32], [2; 32]];
        backend.insert_block(block(1, (0, 100, 200), None, None, hashes.to_vec()));
        for (i, hash) in hashes.into_iter().enumerate() {
            let (tx, receipt) = transaction(hash, 1, i as u64, 1 + i as u64, 50 + 50 * i as u64);
            backend.insert_tx_and_receipt(tx, receipt);
        }
        fee_history(backend, &format!(r#"[1,"latest",{values}]"#))
    };
    for (values, expected) in [
        ("[]", r#""reward":[[]]"#),
        ("[100]", r#""reward":[["0x2"]]"#),
        ("[101]", r#""code":-32602"#),
        ("[50,101]", r#""code":-32602"#),
        ("[-1]", r#""code":-32602"#),
        ("[50,101,102]", r#""code":-32602"#),
        ("[50,100,99]", r#""code":-32602"#),
    ] {
        let response = request(values);
        assert!(response.contains(expected), "{values} -> {response}");
    }
}

/// Stored blocks `heights` with base fee 7, gas used 1 and gas limit 2.
fn stored(heights: &[u64]) -> InMemoryEvmRpcBackend {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    for &number in heights {
        backend.insert_block(block(number, (7, 1, 2), None, None, vec![]));
    }
    backend
}

#[test]
fn a_block_missing_from_the_range_rejects_the_request() {
    // Future cases of RE-011-node115-fee-history-range-rows: the #115 scan returns only the
    // stored heights of the range, the reader 0x2a0acc0 (0x2a0b0ec) and the future (0x2a205d0)
    // compare the row count with the range length, and tag 9 becomes code -32602 with the
    // message `invalid block range`. No partial history is returned.
    let invalid = r#""error":{"code":-32602,"message":"invalid block range"}"#;
    for (case, heights, params) in [
        ("gap-middle", &[8u64, 10][..], r#"["0x3","0xa"]"#),
        ("gap-newest", &[8, 9], r#"["0x3","0xa"]"#),
        ("gap-oldest", &[9, 10], r#"["0x3","0xa"]"#),
        ("all-missing", &[1, 2, 3], r#"["0x3","0xa"]"#),
        ("capped-gap", &[2, 3, 5, 6], r#"["0x9","0x6"]"#),
        ("near-genesis-gap", &[1], r#"["0x5","0x1"]"#),
        ("single-missing", &[9, 11], r#"["0x1","0xa"]"#),
        ("gap-with-rewards", &[8, 10], r#"["0x3","0xa",[10,90]]"#),
    ] {
        let response = fee_history(stored(heights), params);
        assert!(response.contains(invalid), "{case}: {response}");
        assert!(!response.contains("oldestBlock"), "{case}: {response}");
    }
}

#[test]
fn complete_ranges_ignore_neighbouring_blocks() {
    // `neighbours-outside`, `capped-complete` (count 9 capped to 5) and `near-genesis`.
    for (case, heights, params, oldest, ratios) in [
        (
            "neighbours-outside",
            &[6u64, 7, 8, 9, 10, 11, 12][..],
            r#"["0x3","0xa"]"#,
            "0x8",
            3,
        ),
        (
            "capped-complete",
            &[1, 2, 3, 4, 5, 6],
            r#"["0x9","0x6"]"#,
            "0x2",
            5,
        ),
        ("near-genesis", &[0, 1], r#"["0x5","0x1"]"#, "0x0", 2),
    ] {
        let response = fee_history(stored(heights), params);
        let expected = format!(r#""gasUsedRatio":[{}],"#, vec!["0.5"; ratios].join(","));
        assert!(response.contains(&expected), "{case}: {response}");
        assert!(
            response.contains(&format!(r#""oldestBlock":"{oldest}""#)),
            "{case}: {response}"
        );
    }
}

#[test]
fn percentile_order_is_checked_before_the_range_read() {
    // The pair check 0x2a20078..0x2a200b2 precedes the read: with a gap in the range, a
    // descending pair still yields tag 0x17, `invalid reward percentiles`.
    let response = fee_history(stored(&[8, 10]), r#"["0x3","0xa",[60,50]]"#);
    assert!(
        response.contains(r#""error":{"code":-32602,"message":"invalid reward percentiles"}"#),
        "{response}"
    );
}

#[test]
fn missing_block_precedes_reward_underflow() {
    // #115 checks the range at 0x2a0b0ec and 0x2a205d0 before the first reward row.
    // Combine the gap-newest store with the cumulative gas of underflow-1.
    let mut backend = stored(&[9]);
    let hashes = [[1; 32], [2; 32], [3; 32]];
    backend.insert_block(block(8, (5, 9, 18), None, None, hashes.to_vec()));
    for (index, (hash, gas)) in hashes.into_iter().zip([4, 3, 9]).enumerate() {
        let (tx, receipt) = transaction(hash, 8, index as u64, 6, gas);
        backend.insert_tx_and_receipt(tx, receipt);
    }
    let params = r#"[3,"0xa",[50]]"#;
    assert_eq!(
        fee_history(backend.clone(), params),
        r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"invalid block range"}}"#
    );

    // Restoring height 10 reaches the decrease at index 1. The local handler
    // maps the panic at 0x23558a4 to an internal error as a modeling choice.
    backend.insert_block(block(10, (7, 1, 2), None, None, vec![]));
    let response = fee_history(backend, params);
    assert!(response.contains(r#""code":-32603"#), "{response}");
}

#[test]
fn positional_count_zero_skips_bad_pairs_and_omits_reward() {
    // 0x29fe020 selects the radix. Empty magnitudes and separators can reach 0x2a1ff90.
    for count in [
        "0",
        "",
        "_",
        "0x",
        "0X_0",
        "0o_",
        "0B00",
        "0x00000000000000000",
    ] {
        let params = format!(r#"["{count}","0x6",[90,10]]"#);
        assert_eq!(
            fee_history(stored(&[]), &params),
            r#"{"jsonrpc":"2.0","id":7,"result":{"gasUsedRatio":[],"oldestBlock":"0x0"}}"#,
            "{params}"
        );
    }
}

#[test]
fn positional_count_selects_rows_before_reward_encoding() {
    for (count, oldest, reward) in [
        ("_1_", "0x6", "[[]]"),
        ("0b1_0", "0x5", "[[],[]]"),
        ("0O3", "0x4", "[[],[],[]]"),
        ("0x00000000000000004", "0x3", "[[],[],[],[]]"),
        ("18_446_744_073_709_551_615", "0x2", "[[],[],[],[],[]]"),
        ("0o1777777777777777777777", "0x2", "[[],[],[],[],[]]"),
    ] {
        let params = format!(r#"["{count}","0x6",[]]"#);
        let response = fee_history(stored(&[1, 2, 3, 4, 5, 6]), &params);
        let suffix = format!(r#""oldestBlock":"{oldest}","reward":{reward}}}}}"#);
        assert!(response.ends_with(&suffix), "{params} -> {response}");
    }
}

#[test]
fn positional_count_rejects_invalid_digits_and_overflow_before_capping() {
    for count in [
        "0x+1",
        "0b2",
        "0o8",
        "0xg",
        "-1",
        "18446744073709551616",
        "0x1_0000000000000000",
        "0o2000000000000000000000",
    ] {
        let params = format!(r#"["{count}","0x6"]"#);
        let response = fee_history(stored(&[1, 2, 3, 4, 5, 6]), &params);
        assert!(
            response.contains(r#""code":-32602"#),
            "{params} -> {response}"
        );
    }
}

#[test]
fn positional_newest_folds_tags_before_pending_adjustment() {
    // #115 0x2a1fea6: only mode 4 reduces the count before tip lookup.
    for (tag, oldest) in [
        ("LaTeSt", "0xb"),
        ("FINALIZED", "0xb"),
        ("SaFe", "0xb"),
        ("Earliest", "0xb"),
        ("pEnDiNg", "0xc"),
    ] {
        let params = format!(r#"[2,"{tag}"]"#);
        let response = fee_history(stored(&[11, 12]), &params);
        assert!(
            response.contains(&format!(r#""oldestBlock":"{oldest}""#)),
            "{params} -> {response}"
        );
    }
}

#[test]
fn positional_newest_folds_hex_prefix_before_explicit_height_lookup() {
    // Exercise both sides of the 16-byte ASCII loop at 0x141cc89.
    for text in ["0XA", "0X+a", "0X0000000000000A", "0X00000000000000a"] {
        let params = format!(r#"[1,"{text}"]"#);
        let response = fee_history(stored(&[10, 12]), &params);
        assert!(
            response.contains(r#""oldestBlock":"0xa""#),
            "{params} -> {response}"
        );
    }
}

#[test]
fn positional_newest_still_rejects_bad_selectors_before_zero_shortcut() {
    for text in [
        "LATEST ",
        "PENDINH",
        "0X",
        "0X+_",
        "0XG",
        "0X10000000000000000",
    ] {
        let params = format!(r#"[0,"{text}"]"#);
        let response = fee_history(stored(&[]), &params);
        assert!(
            response.contains(r#""code":-32602"#),
            "{params} -> {response}"
        );
    }
}

#[test]
fn reward_option_omitted_or_null_skips_the_field() {
    // #115 0x1e52d54 maps the unseen sentinel to the same word as decoded null.
    let expected = fee_history(stored(&[5, 6]), r#"[2,"0x6"]"#);
    assert!(expected.ends_with(r#""oldestBlock":"0x5"}}"#), "{expected}");
    assert!(!expected.contains(r#""reward":"#));
    for params in [
        r#"[2,"0x6",null]"#,
        r#"{"blockCount":2,"newestBlock":"0x6"}"#,
        r#"{"rewardPercentiles":null,"block_count":2,"newest_block":"0x6"}"#,
        r#"{"newestBlock":"0x6","reward_percentiles":null,"blockCount":"0x2"}"#,
    ] {
        assert_eq!(fee_history(stored(&[5, 6]), params), expected, "{params}");
    }
}

#[test]
fn reward_option_present_keeps_one_row_per_block() {
    for (params, rows) in [
        (r#"[2,"0x6",[]]"#, "[[],[]]"),
        (
            r#"{"newest_block":"0x6","block_count":2,"reward_percentiles":[]}"#,
            "[[],[]]",
        ),
        (
            r#"{"rewardPercentiles":[50],"extra":null,"blockCount":2,"newestBlock":"0x6"}"#,
            r#"[["0x0"],["0x0"]]"#,
        ),
    ] {
        let response = fee_history(stored(&[5, 6]), params);
        let suffix = format!(r#""oldestBlock":"0x5","reward":{rows}}}}}"#);
        assert!(response.ends_with(&suffix), "{params} -> {response}");
    }
}

#[test]
fn reward_option_null_still_counts_as_seen_before_zero_shortcut() {
    // 0x1e52a73 accepts only the unseen sentinel, including across aliases.
    for fields in [
        r#""rewardPercentiles":null,"reward_percentiles":[]"#,
        r#""reward_percentiles":null,"reward_percentiles":null"#,
        r#""rewardPercentiles":false"#,
        r#""rewardPercentiles":[null]"#,
        r#""block_count":0"#,
        r#""newest_block":"0x6""#,
    ] {
        let params = format!(r#"{{"blockCount":0,"newestBlock":"0x6",{fields}}}"#);
        let response = fee_history(stored(&[]), &params);
        assert!(
            response.contains(r#""code":-32602"#),
            "{params} -> {response}"
        );
    }
}
