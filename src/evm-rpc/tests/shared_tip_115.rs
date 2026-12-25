//! The two node #115 poll bodies reach a common block-number callback at
//! 0x2a3eb60. Its value is independent of the last height in the archive.
//! See RE-011-i3922-shared-tip for target execution paths and suspension tests.
use evm_rpc::fee_history_block::{BaseFeeParams, BaseFeeParamsKind};
use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, FeeHistoryResult, InMemoryEvmRpcBackend,
    JsonVal, RpcBlock, RpcLog,
};
use global_constants::ChainName;

const CASES: &str =
    include_str!("../../../research/work-items/RE-011-i3922-shared-tip/vectors.jsonl");

fn get<'a>(obj: &'a JsonVal, key: &str) -> &'a JsonVal {
    obj.get_field(key).unwrap()
}

fn number(value: &JsonVal) -> u64 {
    value.as_u64_strict().unwrap()
}

fn numbers(value: &JsonVal) -> impl Iterator<Item = u64> + '_ {
    value.as_array().unwrap().iter().map(number)
}

fn archive(case: &JsonVal) -> InMemoryEvmRpcBackend {
    let mut db = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    db.base_fee_params = BaseFeeParamsKind::Constant(BaseFeeParams {
        max_change_denominator: 8,
        elasticity_multiplier: 2,
    });
    for height in numbers(get(case, "archive")) {
        let hash = height.to_be_bytes().repeat(4).try_into().unwrap();
        db.insert_block(RpcBlock {
            number: height,
            hash,
            parent_hash: [0; 32],
            timestamp: 1_700_000_000 + height,
            gas_limit: 20,
            gas_used: 10,
            base_fee_per_gas: 100 + height,
            is_big_block: false,
            blob_gas_used: None,
            excess_blob_gas: None,
            tx_hashes: vec![],
            system_transactions: vec![],
        });
        let mut tx_hash = [0x7a; 32];
        tx_hash[16..24].copy_from_slice(&height.to_be_bytes());
        tx_hash[24..].fill(0);
        db.logs.push(RpcLog {
            block_number: height,
            block_hash: hash,
            tx_hash: Some(tx_hash),
            tx_index: 0,
            log_index: 0,
            address: [0xa1; 20],
            topics: vec![],
            data: vec![],
            block_timestamp: Some(1_700_000_000 + height),
            removed: false,
        });
    }
    db
}

fn fee_result(result: &JsonVal) -> FeeHistoryResult {
    let fees = |v| numbers(v).map(u128::from).collect();
    let ratios = |v| numbers(v).map(f64::from_bits).collect();
    FeeHistoryResult {
        base_fee_per_gas: fees(get(result, "base")),
        gas_used_ratio: ratios(get(result, "ratio")),
        base_fee_per_blob_gas: fees(get(result, "blob")),
        blob_gas_used_ratio: ratios(get(result, "blobratio")),
        oldest_block: number(get(result, "oldest")),
        reward: get(result, "reward")
            .as_array()
            .map(|rows| rows.iter().map(fees).collect()),
    }
}

#[test]
fn tags_use_live_state_even_when_the_archive_disagrees() {
    let (mut fees, mut fee_errors, mut logs, mut log_errors) = (0, 0, 0, 0);
    for line in CASES.lines() {
        let case = parse_json(line).unwrap();
        let name = get(&case, "name").as_str().unwrap();
        let request = get(&case, "request");
        let expected = get(&case, "result");
        let mut db = archive(&case);
        let tip = number(get(&case, "tip"));
        db.state_block_number = Some(tip);
        let mut server = EvmRpcServer::new(db, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
        let (_, body) = server.handle_http_body(request.to_compact_json().as_bytes());
        let reply = parse_json(&body).unwrap();
        match get(request, "method").as_str().unwrap() {
            "eth_feeHistory" => {
                if let Some(tag) = expected.get_field("error") {
                    let error = get(&reply, "error");
                    let message = match number(tag) {
                        9 => "invalid block range",
                        23 => "invalid reward percentiles",
                        other => panic!("unexpected error tag {other}"),
                    };
                    assert_eq!(get(error, "code").to_compact_json(), "-32602", "{name}");
                    assert_eq!(get(error, "message").as_str(), Some(message), "{name}");
                    fee_errors += 1;
                } else {
                    let result = fee_result(expected);
                    assert_eq!(
                        body,
                        format!(r#"{{"jsonrpc":"2.0","id":7,"result":{result}}}"#),
                        "{name}"
                    );
                    fees += 1;
                }
            }
            "eth_getLogs" => {
                let charge = get(&case, "charge").as_u64_strict();
                assert_eq!(
                    server.backend.log_range_charges.as_slice(),
                    charge.as_slice(),
                    "{name}"
                );
                if let Some(heights) = expected.get_field("heights") {
                    let actual = get(&reply, "result").as_array().unwrap();
                    assert_eq!(
                        actual
                            .iter()
                            .map(|log| number(get(log, "blockNumber")))
                            .collect::<Vec<_>>(),
                        numbers(heights).collect::<Vec<_>>(),
                        "{name}"
                    );
                    logs += 1;
                } else {
                    let error = get(&reply, "error");
                    for key in ["code", "message"] {
                        assert_eq!(get(error, key), get(expected, key), "{name}");
                    }
                    log_errors += 1;
                }
            }
            method => panic!("unexpected method {method}"),
        }
        let (_, current) = server.handle_http_body(
            br#"{"id":7,"jsonrpc":"2.0","method":"eth_blockNumber","params":[]}"#,
        );
        assert_eq!(
            current,
            format!(r#"{{"jsonrpc":"2.0","id":7,"result":"{tip:#x}"}}"#),
            "{name}"
        );
    }
    assert_eq!((fees, fee_errors, logs, log_errors), (10, 4, 7, 3));
}

#[test]
fn fixtures_without_live_state_can_still_use_the_archive_tip() {
    let case = parse_json(CASES.lines().next().unwrap()).unwrap();
    let mut db = archive(&case);
    assert_eq!(db.latest_block_number(), 15);
    db.state_block_number = Some(0);
    assert_eq!(db.latest_block_number(), 0);
    db.state_block_number = None;
    assert_eq!(db.latest_block_number(), 15);
}
