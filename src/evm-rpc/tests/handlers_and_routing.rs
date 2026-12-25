use evm::{EvmAccountRecord, BIG_BLOCK_GAS_LIMIT, SMALL_BLOCK_GAS_LIMIT};
use evm_rpc::{
    EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, RpcBlock, RpcLog, RpcReceipt,
    RpcTransaction, EVM_RPC_ALL_METHOD_COUNT, EVM_RPC_MAX_BODY_BYTES, JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JSONRPC_SERVER_ERROR,
    LOG_FILTER_LIMIT_ERROR, MAX_FILTER_ITEMS, MSG_INVALID_PARAMS, MSG_INVALID_REQUEST,
    MSG_METHOD_NOT_FOUND, MSG_PARSE_ERROR,
};
use global_constants::ChainName;

fn seeded_server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let user = [0x11; 20];
    let contract = [0x22; 20];
    let slot = {
        let mut s = [0u8; 32];
        s[31] = 0x05;
        s
    };
    let slot_val = {
        let mut v = [0u8; 32];
        v[31] = 0x99;
        v
    };
    backend.state.set_account(
        user,
        EvmAccountRecord {
            nonce: 7,
            balance: 0x1234_5678,
            code_hash: [0u8; 32],
        },
    );
    backend
        .state
        .set_contract(contract, [0xaa; 32], vec![0x60, 0x2a, 0x60, 0x00, 0xf3]);
    backend.state.sstore(contract, slot, slot_val);
    backend.big_block_users.insert(user);

    let b1_hash = [0xb1; 32];
    let tx_hash = [0xc1; 32];
    let sys_hash = [0xd1; 32];
    let topic0 = [0xe0; 32];

    let log = RpcLog {
        block_number: 1,
        block_hash: b1_hash,
        tx_hash: Some(tx_hash),
        tx_index: 0,
        log_index: 0,
        address: contract,
        topics: vec![topic0],
        data: vec![0xde, 0xad],
        block_timestamp: None,
        removed: false,
    };
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: tx_hash,
            block_hash: b1_hash,
            block_number: 1,
            tx_index: 0,
            from: user,
            to: Some(contract),
            value: 42,
            gas: 21_000,
            gas_price: 100_000_000,
            nonce: 6,
            input: vec![0x01, 0x02],
            dynamic_fee: None,
            blob_count: None,
        },
        RpcReceipt {
            tx_hash,
            block_hash: b1_hash,
            block_number: 1,
            tx_index: 0,
            status: 1,
            gas_used: 21_000,
            blob_gas_price: None,
            cumulative_gas_used: 21_000,
            tx_type: 0,
            logs: vec![log],
        },
    );
    backend.insert_block(RpcBlock {
        number: 1,
        hash: b1_hash,
        parent_hash: [0u8; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: SMALL_BLOCK_GAS_LIMIT,
        gas_used: 1_500_000,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![tx_hash],
        system_transactions: vec![RpcTransaction {
            hash: sys_hash,
            block_hash: [0; 32],
            block_number: 99,
            tx_index: 42,
            ..backend.transactions[&tx_hash].clone()
        }],
    });
    backend.insert_block(RpcBlock {
        number: 2,
        hash: [0xb2; 32],
        parent_hash: b1_hash,
        timestamp: 1_700_000_003,
        is_big_block: true,
        gas_limit: BIG_BLOCK_GAS_LIMIT,
        gas_used: 15_000_000,
        base_fee_per_gas: 300_000_000,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: vec![],
        system_transactions: vec![],
    });

    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0))
}

#[test]
fn all_29_node115_methods_registered_and_exercised() {
    let mut srv = seeded_server();
    assert_eq!(srv.router.len(), EVM_RPC_ALL_METHOD_COUNT);

    let user_hex = format!("0x{}", "11".repeat(20));
    let contract_hex = format!("0x{}", "22".repeat(20));
    let b1_hex = format!("0x{}", "b1".repeat(32));
    let tx_hex = format!("0x{}", "c1".repeat(32));
    let sys_hex = format!("0x{}", "d1".repeat(32));

    let calls: Vec<(&str, &str)> = vec![
        (r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#, r#""result":"0x2""#),
        (r#"{"jsonrpc":"2.0","id":2,"method":"eth_chainId","params":[]}"#, r#""result":"0x3e7""#),
        (r#"{"jsonrpc":"2.0","id":3,"method":"net_version","params":[]}"#, r#""result":"999""#),
        (r#"{"jsonrpc":"2.0","id":4,"method":"web3_clientVersion","params":[]}"#, r#""result":"hyperliquid evm Mainnet""#),
        (r#"{"jsonrpc":"2.0","id":5,"method":"eth_syncing","params":[]}"#, r#""result":false"#),
        (r#"{"jsonrpc":"2.0","id":6,"method":"eth_gasPrice","params":[]}"#, r#""result":"0xbebc200""#),
        (r#"{"jsonrpc":"2.0","id":7,"method":"eth_bigBlockGasPrice","params":[]}"#, r#""result":"0x11e1a300""#),
        (r#"{"jsonrpc":"2.0","id":8,"method":"eth_maxPriorityFeePerGas","params":[]}"#, r#""result":"0x0""#),
    ];
    for (req, expected_substr) in calls {
        let (code, body) = srv.handle_http_body(req.as_bytes());
        assert_eq!(code, 200);
        assert!(body.contains(expected_substr), "req={req} got={body}");
    }

    // Account, code, storage, big-block flag
    let (_, bal) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":9,"method":"eth_getBalance","params":["{user_hex}","latest"]}}"#).as_bytes(),
    );
    assert!(bal.contains(r#""result":"0x12345678""#), "got {bal}");

    let (_, nonce) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":10,"method":"eth_getTransactionCount","params":["{user_hex}","latest"]}}"#).as_bytes(),
    );
    assert!(nonce.contains(r#""result":"0x7""#), "got {nonce}");

    let (_, code_res) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":11,"method":"eth_getCode","params":["{contract_hex}","latest"]}}"#).as_bytes(),
    );
    assert!(code_res.contains(r#""result":"0x602a6000f3""#), "got {code_res}");

    let (_, stor) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":12,"method":"eth_getStorageAt","params":["{contract_hex}","0x5","latest"]}}"#).as_bytes(),
    );
    assert!(stor.contains(&format!(r#""result":"0x{}99""#, "00".repeat(31))), "got {stor}");

    let (_, ubb) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":13,"method":"eth_usingBigBlocks","params":["{user_hex}"]}}"#).as_bytes(),
    );
    assert!(ubb.contains(r#""result":true"#), "got {ubb}");

    // Block, tx, receipt, system-tx methods
    let (_, blk_num) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":14,"method":"eth_getBlockByNumber","params":["0x1",false]}"#,
    );
    assert!(blk_num.contains(&tx_hex), "got {blk_num}");

    let (_, blk_hash) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":15,"method":"eth_getBlockByHash","params":["{b1_hex}",true]}}"#).as_bytes(),
    );
    assert!(blk_hash.contains(r#""gas":"0x5208""#), "got {blk_hash}");

    let (_, tx_cnt_n) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":16,"method":"eth_getBlockTransactionCountByNumber","params":["0x1"]}"#,
    );
    assert!(tx_cnt_n.contains(r#""result":"0x1""#));

    let (_, tx_cnt_h) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":17,"method":"eth_getBlockTransactionCountByHash","params":["{b1_hex}"]}}"#).as_bytes(),
    );
    assert!(tx_cnt_h.contains(r#""result":"0x1""#));

    let (_, tx_by_h) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":18,"method":"eth_getTransactionByHash","params":["{tx_hex}"]}}"#).as_bytes(),
    );
    assert!(tx_by_h.contains(r#""value":"0x2a""#));

    let (_, tx_by_ni) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":19,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x0"]}"#,
    );
    assert!(tx_by_ni.contains(&tx_hex));

    let (_, tx_by_hi) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":20,"method":"eth_getTransactionByBlockHashAndIndex","params":["{b1_hex}","0x0"]}}"#).as_bytes(),
    );
    assert!(tx_by_hi.contains(&tx_hex));

    let (_, rcpt) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":21,"method":"eth_getTransactionReceipt","params":["{tx_hex}"]}}"#).as_bytes(),
    );
    assert!(rcpt.contains(r#""status":"0x1""#));

    let (_, blk_rcpts) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":22,"method":"eth_getBlockReceipts","params":["0x1"]}"#,
    );
    assert!(blk_rcpts.contains(&tx_hex));

    let (_, sys_n) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":23,"method":"eth_getSystemTxsByBlockNumber","params":["0x1"]}"#,
    );
    assert!(sys_n.contains(&sys_hex));

    let (_, sys_h) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":24,"method":"eth_getSystemTxsByBlockHash","params":["{b1_hex}"]}}"#).as_bytes(),
    );
    assert!(sys_h.contains(&sys_hex));

    // feeHistory, call, estimateGas, getLogs, sendRawTransaction
    let (_, fh) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":25,"method":"eth_feeHistory","params":["0x2","latest",[25,75]]}"#,
    );
    assert!(fh.contains(r#""oldestBlock":"0x1""#), "got {fh}");
    assert!(fh.contains(r#""gasUsedRatio":[0.5,0.5]"#), "got {fh}");

    let (_, call_res) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":26,"method":"eth_call","params":[{{"to":"{contract_hex}"}},"latest"]}}"#).as_bytes(),
    );
    assert!(call_res.contains(r#""result":"0x""#));

    let (_, est) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":27,"method":"eth_estimateGas","params":[{{"from":"{user_hex}","to":"{contract_hex}"}}]}}"#).as_bytes(),
    );
    assert!(est.contains(r#""result":"0x5208""#));

    let (_, logs) = srv.handle_http_body(
        format!(r#"{{"jsonrpc":"2.0","id":28,"method":"eth_getLogs","params":[{{"fromBlock":"0x1","toBlock":"0x2","address":"{contract_hex}"}}]}}"#).as_bytes(),
    );
    assert!(logs.contains(r#""data":"0xdead""#), "got {logs}");

    let peer_hash = "ab".repeat(32);
    srv.backend
        .queue_forward_body(&format!(r#"{{"result":"0x{peer_hash}"}}"#))
        .unwrap();
    let (_, fwd) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":29,"method":"eth_sendRawTransaction","params":["0x02f80102"]}"#,
    );
    assert!(fwd.contains(&format!(r#""result":"0x{peer_hash}""#)), "got {fwd}");
    assert_eq!(srv.backend.forwarded_raw_txs, vec![vec![0x02, 0xf8, 0x01, 0x02]]);
}

#[test]
fn adversarial_jsonrpc_errors_batch_limits_and_limiter_throttling() {
    let mut srv = seeded_server();

    // 1. Oversized HTTP body (> 2 MiB = 0x200000) -> 413
    let huge = vec![b' '; EVM_RPC_MAX_BODY_BYTES + 1];
    let (status, body) = srv.handle_http_body(&huge);
    assert_eq!(status, 413);
    assert_eq!(body, "Failed to buffer the request body: length limit exceeded");

    // 2. Malformed JSON -> -32700 "Parse error"
    let (status, body) = srv.handle_http_body(br#"{"jsonrpc":"2.0""#);
    assert_eq!(status, 200);
    assert!(body.contains(&JSONRPC_PARSE_ERROR.to_string()));
    assert!(body.contains(MSG_PARSE_ERROR));

    // 3. Empty batch [] and invalid jsonrpc version -> -32600 "Invalid request"
    let (_, empty_batch) = srv.handle_http_body(b"[]");
    assert!(empty_batch.contains(&JSONRPC_INVALID_REQUEST.to_string()));
    assert!(empty_batch.contains(MSG_INVALID_REQUEST));

    let (_, bad_ver) = srv.handle_http_body(br#"{"jsonrpc":"1.0","id":"a","method":"eth_blockNumber"}"#);
    assert!(bad_ver.contains(r#""id":"a""#));
    assert!(bad_ver.contains(&JSONRPC_INVALID_REQUEST.to_string()));

    // 4. Unknown method -> -32601 "Method not found"
    let (_, unknown) = srv.handle_http_body(br#"{"jsonrpc":"2.0","id":7,"method":"debug_traceBlock"}"#);
    assert!(unknown.contains(&JSONRPC_METHOD_NOT_FOUND.to_string()));
    assert!(unknown.contains(MSG_METHOD_NOT_FOUND));

    // 5. Invalid params (bad address, bad raw tx hex, >1000 log filter addresses) -> -32602
    let (_, bad_addr) = srv.handle_http_body(br#"{"jsonrpc":"2.0","id":8,"method":"eth_getBalance","params":["0x1234"]}"#);
    assert!(bad_addr.contains(&JSONRPC_INVALID_PARAMS.to_string()));
    assert!(bad_addr.contains(MSG_INVALID_PARAMS));

    let (_, bad_raw) = srv.handle_http_body(br#"{"jsonrpc":"2.0","id":9,"method":"eth_sendRawTransaction","params":["0xzz"]}"#);
    assert!(bad_raw.contains(&JSONRPC_INVALID_PARAMS.to_string()));

    // #115 counts distinct addresses (hash-set items), so the 1001 entries must differ.
    let too_many_addrs: Vec<String> = (0..=MAX_FILTER_ITEMS)
        .map(|i| format!(r#""0x{i:040x}""#))
        .collect();
    let log_req = format!(
        r#"{{"jsonrpc":"2.0","id":10,"method":"eth_getLogs","params":[{{"address":[{}]}}]}}"#,
        too_many_addrs.join(",")
    );
    let (_, too_many) = srv.handle_http_body(log_req.as_bytes());
    assert!(too_many.contains(&JSONRPC_INVALID_PARAMS.to_string()));
    assert!(too_many.contains(LOG_FILTER_LIMIT_ERROR));

    // 6. Batch request with mixed valid + invalid calls preserves order & IDs
    let (_, batch) = srv.handle_http_body(
        br#"[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"},{"jsonrpc":"2.0","id":2,"method":"eth_nope"}]"#,
    );
    assert!(batch.starts_with('[') && batch.ends_with(']'));
    assert!(batch.contains(r#""id":1,"result":"0x3e7""#));
    assert!(batch.contains(r#""id":2,"error":{"code":-32601"#));

    // 7. Exhausted ExpensiveCallLimiter returns -32000 server error
    let mut throttled = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Testnet),
        ExpensiveCallLimiter::new(0, 0, 1.0, 1.0),
    );
    let (_, lim_err) = throttled.handle_http_body(
        br#"{"jsonrpc":"2.0","id":11,"method":"eth_call","params":[{}]}"#,
    );
    assert!(lim_err.contains(&JSONRPC_SERVER_ERROR.to_string()));
    assert!(lim_err.contains("rate limit"));
}

#[test]
fn block_number_archive_routes() {
    use evm_rpc::{parse_json, JsonVal};
    let mut differences = Vec::new();
    for (input, number) in [
        ("latest", Some("0x2")),
        ("safe", Some("0x2")),
        ("finalized", Some("0x2")),
        ("earliest", Some("0x0")),
        ("pending", None),
        ("0x1", Some("0x1")),
        // #115 reads any height through 0x2a0bf50; an absent block is -32603
        // (RE-011-i3922-block-number-missing), not null.
        ("0xffffffffffffffff", Some("error")),
        ("0x0000000000000000000000000000000000000000000000000000000000000001", Some("0x1")),
    ] {
        for full in [true, false] {
            let mut srv = seeded_server();
            let mut genesis = srv.backend.blocks_by_number[&1].clone();
            genesis.number = 0;
            genesis.hash = [0x70; 32];
            genesis.tx_hashes.clear();
            srv.backend.insert_block(genesis);
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["{input}",{full}]}}"#
            );
            let (status, reply) = srv.handle_http_body(body.as_bytes());
            assert_eq!(status, 200);
            let value = parse_json(&reply).unwrap();
            let got = match value.get_field("result") {
                Some(JsonVal::Null) => None,
                Some(block) => Some(block.get_field("number").unwrap().as_str().unwrap()),
                None => Some("error"),
            };
            if got != number {
                differences.push((input, full, got.map(str::to_owned), number));
            }
        }
    }
    assert!(differences.is_empty(), "{differences:?}");
}

#[test]
fn transaction_number_archive_routes() {
    use evm_rpc::{parse_json, JsonVal};
    let mut differences = Vec::new();
    let hash = format!("0x{}", "c1".repeat(32));
    for (input, count, first) in [
        ("latest", Some("0x1"), Some(hash.as_str())),
        ("safe", Some("0x1"), Some(hash.as_str())),
        ("finalized", Some("0x1"), Some(hash.as_str())),
        ("earliest", Some("0x0"), None),
        ("pending", None, None),
        ("0x0", Some("0x0"), None),
        ("0x1", Some("0x1"), Some(hash.as_str())),
        ("0x0000000000000000000000000000000000000000000000000000000000000001", Some("0x1"), Some(hash.as_str())),
    ] {
        for (method, suffix, expected) in [
            ("eth_getBlockTransactionCountByNumber", "", count),
            ("eth_getTransactionByBlockNumberAndIndex", r#","0x0""#, first),
            ("eth_getTransactionByBlockNumberAndIndex", r#","0x1""#, None),
        ] {
            let mut srv = seeded_server();
            let mut genesis = srv.backend.blocks_by_number.remove(&2).unwrap();
            srv.backend.hash_to_number.remove(&genesis.hash);
            genesis.number = 0;
            srv.backend.insert_block(genesis);
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"{method}","params":["{input}"{suffix}]}}"#
            );
            let (status, reply) = srv.handle_http_body(body.as_bytes());
            assert_eq!(status, 200);
            let value = parse_json(&reply).unwrap();
            let got = match value.get_field("result") {
                Some(JsonVal::Null) => None,
                Some(result) if suffix.is_empty() => Some(result.as_str().unwrap()),
                Some(tx) => Some(tx.get_field("hash").unwrap().as_str().unwrap()),
                None => Some("error"),
            };
            if got != expected {
                differences.push((input, suffix, got.map(str::to_owned), expected));
            }
        }
    }
    assert!(differences.is_empty(), "{differences:?}");
}

#[test]
fn system_archive_presence() {
    use evm_rpc::{parse_json, JsonVal};
    let mut differences = Vec::new();
    let empty = format!("0x{}", "b2".repeat(32));
    let missing = format!("0x{}", "ff".repeat(32));
    let padded = format!("0x{:064x}", 2);
    for (kind, selector, expected) in [
        ("Number", "pending", None),
        ("Number", "latest", Some(0)),
        ("Number", "safe", Some(0)),
        ("Number", "finalized", Some(0)),
        ("Number", "earliest", Some(1)),
        ("Number", "0x0", Some(1)),
        ("Number", &padded, Some(0)),
        ("Number", "0x1", Some(1)),
        ("Hash", &empty, Some(0)),
        ("Hash", &missing, None),
    ] {
        let mut srv = seeded_server();
        let mut genesis = srv.backend.blocks_by_number[&1].clone();
        genesis.number = 0;
        genesis.hash = [0xab; 32];
        srv.backend.insert_block(genesis);
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"eth_getSystemTxsByBlock{kind}","params":["{selector}"]}}"#
        );
        let (status, reply) = srv.handle_http_body(body.as_bytes());
        assert_eq!(status, 200);
        let value = parse_json(&reply).unwrap();
        match value.get_field("result") {
            Some(JsonVal::Null) if expected.is_none() => {}
            Some(JsonVal::Array(rows)) if Some(rows.len()) == expected => {}
            _ => differences.push((kind, selector, reply)),
        }
    }
    assert!(differences.is_empty(), "{differences:?}");
}

#[test]
fn system_transaction_objects() {
    use evm_rpc::parse_json;
    let block_hash = format!("0x{}", "b1".repeat(32));
    let mut differences = Vec::new();
    for (kind, selector) in [("Number", "0x1"), ("Hash", block_hash.as_str())] {
        let mut srv = seeded_server();
        let block = srv.backend.blocks_by_number.get_mut(&1).unwrap();
        let mut second = block.system_transactions[0].clone();
        second.hash = [0xd2; 32];
        block.system_transactions.push(second);
        block.system_transactions.reverse();
        // The second #115 system row has its own fee inputs and no block base fee.
        block.system_transactions[1].dynamic_fee = Some(evm_rpc::DynamicFee {
            max_fee_per_gas: (1 << 64) + 7,
            max_priority_fee_per_gas: (1 << 64) + 1,
        });
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"eth_getSystemTxsByBlock{kind}","params":["{selector}"]}}"#
        );
        let (status, reply) = srv.handle_http_body(body.as_bytes());
        assert_eq!(status, 200);
        let value = parse_json(&reply).unwrap();
        let rows = value.get_field("result").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].get_field("maxFeePerGas").is_none());
        assert!(rows[0].get_field("maxPriorityFeePerGas").is_none());
        for (key, expected) in [
            ("maxFeePerGas", "0x10000000000000007"),
            ("maxPriorityFeePerGas", "0x10000000000000001"),
            ("gasPrice", "0x10000000000000007"),
        ] {
            assert_eq!(rows[1].get_field(key).and_then(|v| v.as_str()), Some(expected));
        }
        for (row, byte, index) in [(&rows[0], "d2", "0x0"), (&rows[1], "d1", "0x1")] {
            let hash = format!("0x{}", byte.repeat(32));
            for (name, expected) in [
                ("hash", hash.as_str()),
                ("blockHash", &block_hash),
                ("blockNumber", "0x1"),
                ("transactionIndex", index),
            ] {
                if row.get_field(name).and_then(|v| v.as_str()) != Some(expected) {
                    differences.push((kind, byte, name));
                }
            }
            assert!(row.get_field("blockTimestamp").is_none());
        }
    }
    assert!(differences.is_empty(), "{differences:?}");
}

#[test]
fn block_bloom_covers_only_its_own_receipts_in_both_transaction_views() {
    fn check(srv: &mut EvmRpcServer, height: u64, hash_byte: &str, bits: &[usize]) {
        let mut bytes = [0u8; 256];
        for &bit in bits {
            bytes[255 - bit / 8] |= 1 << (bit % 8);
        }
        let expected = format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let hash = format!("0x{}", hash_byte.repeat(32));
        for (method, selector) in [
            ("eth_getBlockByNumber", format!("0x{height:x}")),
            ("eth_getBlockByHash", hash),
        ] {
            for full in [false, true] {
                let body = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{selector}",{full}]}}"#
                );
                let (status, reply) = srv.handle_http_body(body.as_bytes());
                assert_eq!(status, 200);
                let parsed = evm_rpc::parse_json(&reply).unwrap();
                let result = parsed.get_field("result").unwrap();
                assert_eq!(
                    result.get_field("logsBloom").and_then(|v| v.as_str()),
                    Some(expected.as_str()),
                    "{method} full={full} height={height} bits={bits:?}"
                );
                let bloom_at = reply.find(r#""logsBloom":"#).unwrap();
                assert!(reply.find(r#""parentHash":"#).unwrap() < bloom_at);
                assert!(bloom_at < reply.find(r#""number":"#).unwrap());
            }
        }
    }

    // Low bit of the last byte is bit zero. These are the bits observed in
    // the #115 scalar writer replay in RE-011-i3922-block-logs-bloom.
    let mut srv = seeded_server();
    let first = [260, 556, 688, 867, 958, 1092];
    let both = [
        236, 260, 381, 556, 688, 778, 814, 867, 958, 1030, 1092, 1546, 1822, 1936, 2009,
    ];
    check(&mut srv, 2, "b2", &[]);
    check(&mut srv, 1, "b1", &first);

    let mut tx = srv.backend.transactions[&[0xc1; 32]].clone();
    let mut receipt = srv.backend.receipts[&tx.hash].clone();
    tx.hash = [0xc2; 32];
    tx.tx_index = 1;
    tx.nonce += 1;
    receipt.tx_hash = tx.hash;
    receipt.tx_index = 1;
    receipt.cumulative_gas_used += receipt.gas_used;
    let log = &mut receipt.logs[0];
    log.tx_hash = Some(tx.hash);
    log.tx_index = 1;
    log.log_index = 1;
    log.address = [0x33; 20];
    log.topics = vec![[0x55; 32], [0xf0; 32]];
    log.data = vec![0xbe, 0xef];
    srv.backend
        .blocks_by_number
        .get_mut(&1)
        .unwrap()
        .tx_hashes
        .push(tx.hash);
    srv.backend.insert_tx_and_receipt(tx, receipt);
    check(&mut srv, 1, "b1", &both);
    check(&mut srv, 2, "b2", &[]);

    // Header bytes take precedence over the reconstructed receipt union,
    // including the all-zero header. Exercise the two most distant bits.
    srv.backend.header_blooms.insert([0xb1; 32], [0; 256]);
    let mut archived = [0; 256];
    archived[0] = 0x80;
    archived[255] = 1;
    srv.backend.header_blooms.insert([0xb2; 32], archived);
    check(&mut srv, 1, "b1", &[]);
    check(&mut srv, 2, "b2", &[0, 2047]);
}

#[test]
fn block_blob_gas_used() {
    use evm_rpc::{parse_json, JsonVal};

    let hash = format!("0x{}", "b1".repeat(32));
    for (used, expected, excess, expected_excess) in [
        (None, None, Some(42), Some("0x2a")),
        (Some(0), Some("0x0"), Some(42), Some("0x2a")),
        (Some(0xabc), Some("0xabc"), Some(42), Some("0x2a")),
        (Some(u64::MAX), Some("0xffffffffffffffff"), Some(42), Some("0x2a")),
        (None, None, None, None),
        (Some(42), Some("0x2a"), None, None),
        (None, None, Some(0), Some("0x0")),
        (Some(0), Some("0x0"), Some(u64::MAX), Some("0xffffffffffffffff")),
    ] {
        for (method, selector) in [
            ("eth_getBlockByNumber", "0x1"),
            ("eth_getBlockByHash", &hash),
        ] {
            for full in [false, true] {
                let mut srv = seeded_server();
                let block = srv.backend.blocks_by_number.get_mut(&1).unwrap();
                block.blob_gas_used = used;
                block.excess_blob_gas = excess;
                let body = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{selector}",{full}]}}"#
                );
                let (status, reply) = srv.handle_http_body(body.as_bytes());
                assert_eq!(status, 200);
                let value = parse_json(&reply).unwrap();
                let result = value.get_field("result").unwrap();
                assert_eq!(result.get_field("number").unwrap().as_str(), Some("0x1"));
                assert_eq!(
                    result.get_field("blobGasUsed"),
                    expected.map(|s| JsonVal::Str(s.into())).as_ref(),
                    "{method} full={full} used={used:?}"
                );
                assert_eq!(
                    result.get_field("excessBlobGas"),
                    expected_excess.map(|s| JsonVal::Str(s.into())).as_ref(),
                    "{method} full={full} used={used:?} excess={excess:?}"
                );
                if used.is_some() && excess.is_some() {
                    let first = reply.find(r#""blobGasUsed":"#).unwrap();
                    let second = reply.find(r#""excessBlobGas":"#).unwrap();
                    assert!(first < second);
                }
            }
        }
    }
}

#[test]
fn receipt_blob_gas_price() {
    use evm_rpc::parse_json;

    // #115's assembler always passes a zeroed blob-price Option, so receipt replies never
    // carry blobGasPrice — even when the stored row carries Some(..).
    let hash = format!("0x{}", "c1".repeat(32));
    for price in [None, Some(0), Some(0xab), Some(1 << 64), Some(u128::MAX)] {
        let mut srv = seeded_server();
        srv.backend
            .receipts
            .get_mut(&[0xc1; 32])
            .unwrap()
            .blob_gas_price = price;
        for (method, param) in [
            ("eth_getTransactionReceipt", hash.as_str()),
            ("eth_getBlockReceipts", "0x1"),
        ] {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{param}"]}}"#);
            let (status, reply) = srv.handle_http_body(body.as_bytes());
            assert_eq!(status, 200);
            let value = parse_json(&reply).unwrap();
            let result = value.get_field("result").unwrap();
            let receipt = if method == "eth_getBlockReceipts" {
                &result.as_array().unwrap()[0]
            } else {
                result
            };
            assert_eq!(
                receipt.get_field("transactionHash").unwrap().as_str(),
                Some(hash.as_str())
            );
            assert_eq!(
                receipt.get_field("blobGasPrice"),
                None,
                "{method} {price:?}"
            );
        }
    }
}

#[test]
fn receipt_stored_blob_gas_price_never_reaches_reply() {
    let hash = format!("0x{}", "c1".repeat(32));
    for (method, param) in [
        ("eth_getTransactionReceipt", hash.as_str()),
        ("eth_getBlockReceipts", "0x1"),
    ] {
        let query =
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{param}"]}}"#);
        let mut srv = seeded_server();
        let (status, absent) = srv.handle_http_body(query.as_bytes());
        assert_eq!(status, 200);
        assert!(!absent.contains(r#""blobGasPrice""#));

        srv.backend
            .receipts
            .get_mut(&[0xc1; 32])
            .unwrap()
            .blob_gas_price = Some((1 << 64) + 1);
        let (status, present) = srv.handle_http_body(query.as_bytes());
        assert_eq!(status, 200);
        assert!(!present.contains(r#""blobGasPrice""#), "{method}: {present}");
        assert_eq!(present, absent, "{method}");
    }
}

#[test]
fn receipt_field_order_both_methods() {
    use evm_rpc::{parse_json, JsonVal};

    // #115 0x298a400..0x298a45d, then 0x299dd10..0x299ddbb.
    let expected = [
        "status",
        "cumulativeGasUsed",
        "logs",
        "transactionHash",
        "transactionIndex",
        "blockHash",
        "blockNumber",
        "gasUsed",
    ];
    let hash = format!("0x{}", "c1".repeat(32));
    let mut srv = seeded_server();
    let orders = [
        ("eth_getTransactionReceipt", hash.as_str()),
        ("eth_getBlockReceipts", "0x1"),
    ]
    .map(|(method, param)| {
        let query =
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{param}"]}}"#);
        let (status, reply) = srv.handle_http_body(query.as_bytes());
        assert_eq!(status, 200);
        let value = parse_json(&reply).unwrap();
        let result = value.get_field("result").unwrap();
        let receipt = if method == "eth_getBlockReceipts" {
            &result.as_array().unwrap()[0]
        } else {
            result
        };
        // Object entries retain wire order. Nested logs also have transactionHash.
        let JsonVal::Object(fields) = receipt else {
            panic!("expected receipt from {method}");
        };
        fields
            .iter()
            .filter(|(key, _)| expected.contains(&key.as_str()))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>()
    });
    assert_eq!(orders, [expected, expected]);
}

#[test]
fn transaction_fee_fields_follow_the_stored_envelope() {
    use evm_rpc::{parse_json, DynamicFee, JsonVal};

    // #115 0x29898ed, 0x2989d35 and 0x2989680 write both caps, even zero.
    // 0x2961ff4 and 0x298a1bd put gasPrice between nonce and gas instead.
    let block = format!("0x{}", "b1".repeat(32));
    let hash = format!("0x{}", "c1".repeat(32));
    // The ordinary base is 0xbebc200. Include a cap below it (the receipt
    // price differs), a binding cap, zero priority and upper-limb carries.
    let cases = [
        (0, 0, "0x0", "0x0", "0xbebc200"),
        (200_000_003, 9, "0xbebc203", "0x9", "0xbebc203"),
        (1 << 64, 0, "0x10000000000000000", "0x0", "0xbebc200"),
        (u128::MAX, (1 << 64) + 10, "0xffffffffffffffffffffffffffffffff",
            "0x1000000000000000a", "0x1000000000bebc20a"),
        (u128::MAX, u128::MAX, "0xffffffffffffffffffffffffffffffff",
            "0xffffffffffffffffffffffffffffffff", "0xffffffffffffffffffffffffffffffff"),
    ];
    for caps in cases.into_iter().map(Some).chain([None]) {
        for (method, params) in [
            ("eth_getTransactionByHash", format!(r#""{hash}""#)),
            ("eth_getTransactionByBlockNumberAndIndex", r#""0x1","0x0""#.into()),
            ("eth_getTransactionByBlockHashAndIndex", format!(r#""{block}","0x0""#)),
            ("eth_getBlockByNumber", r#""0x1",true"#.into()),
            ("eth_getBlockByHash", format!(r#""{block}",true"#)),
            ("eth_getSystemTxsByBlockNumber", r#""0x1""#.into()),
            ("eth_getSystemTxsByBlockHash", format!(r#""{block}""#)),
            ("eth_getBlockByNumber", r#""0x1",false"#.into()),
            ("eth_getBlockByHash", format!(r#""{block}",false"#)),
        ] {
            let mut server = seeded_server();
            let backend = &mut server.backend;
            let fee = caps.map(|(max_fee_per_gas, max_priority_fee_per_gas, _, _, _)| DynamicFee {
                max_fee_per_gas,
                max_priority_fee_per_gas,
            });
            backend.transactions.get_mut(&[0xc1; 32]).unwrap().dynamic_fee = fee;
            backend.blocks_by_number.get_mut(&1).unwrap().system_transactions[0].dynamic_fee = fee;
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[{params}]}}"#
            );
            let (status, reply) = server.handle_http_body(body.as_bytes());
            assert_eq!(status, 200);
            let value = parse_json(&reply).unwrap();
            let result = value.get_field("result").unwrap();
            let tx = match result {
                JsonVal::Array(rows) => &rows[0],
                _ => match result.get_field("transactions") {
                    Some(rows) => &rows.as_array().unwrap()[0],
                    None => result,
                },
            };
            if params.ends_with(",false") {
                assert_eq!(tx.as_str(), Some(hash.as_str()));
                assert!(!reply.contains("maxFeePerGas") && !reply.contains("maxPriorityFeePerGas"));
                continue;
            }
            let price = match caps {
                Some((_, _, cap, _, _)) if method.starts_with("eth_getSystem") => cap,
                Some((_, _, _, _, ordinary)) => ordinary,
                None => "0x5f5e100",
            };
            assert_eq!(tx.get_field("gasPrice").and_then(JsonVal::as_str), Some(price), "{method}");
            if caps.is_some() {
                let sender = "11".repeat(20);
                assert!(reply.contains(&format!(r#""from":"0x{sender}","gasPrice":"{price}""#)));
            }
            assert_eq!(reply.matches(r#""gasPrice":"#).count(), 1);
            for key in ["maxFeePerGas", "maxPriorityFeePerGas"] {
                assert_eq!(reply.matches(key).count(), usize::from(caps.is_some()), "{method}: {reply}");
            }
            let group = match caps {
                Some((_, _, max, tip, _)) => format!(
                    r#""nonce":"0x6","gas":"0x5208","maxFeePerGas":"{max}","maxPriorityFeePerGas":"{tip}","to":"#
                ),
                None => r#""nonce":"0x6","gasPrice":"0x5f5e100","gas":"0x5208","to":"#.to_owned(),
            };
            assert!(reply.contains(&group), "{method}: {reply}");
        }
    }
}

#[test]
fn transaction_price_uses_the_constructor_even_above_the_cap() {
    use evm_rpc::{handlers::format_tx_json, parse_json, receipt_price, DynamicFee, JsonVal};

    // #115 constructor 0x16ef450, projected through the outer 0x22e0590 writer.
    let mut server = seeded_server();
    let row = server.backend.transactions.get_mut(&[0xc1; 32]).unwrap();
    for (cap, tip, base, price) in [
        (40, 3, None, "0x28"),
        (40, 3, Some(0), "0x3"),
        (40, 3, Some(10), "0xd"),
        (40, 3, Some(38), "0x28"),
        (40, 3, Some(40), "0x28"),
        (40, 3, Some(41), "0x29"),
        (1 << 64, 1, Some(u64::MAX), "0x10000000000000000"),
    ] {
        row.dynamic_fee = Some(DynamicFee { max_fee_per_gas: cap, max_priority_fee_per_gas: tip });
        let reply = parse_json(&format_tx_json(row, base)).unwrap();
        assert_eq!(reply.get_field("gasPrice").and_then(JsonVal::as_str), Some(price));
        if base == Some(41) {
            assert_eq!(receipt_price(row, base), 40);
        }
    }
}
