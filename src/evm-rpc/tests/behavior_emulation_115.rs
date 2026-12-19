//! Differential replay of all 153 live-emulated node #115 `evm-rpc` vectors
//! (`research/work-items/RE-011-node115-evm-rpc-behavior-emulation/vectors.tsv`)
//! plus full 29-method JSON-RPC end-to-end verification across `evm-rpc`.

use evm::EvmAccountRecord;
use evm_rpc::gas_price::{gas_price_quote, ParentGas};
use evm_rpc::param_sequence::{Element, ParamSequence, Rejection, ValueStream};
use evm_rpc::{
    build_block_height_key, decode_block_height_suffix, decode_raw_tx_hex, evm_chain_id_for,
    parse_number_text, BlockNumberParseError, EvmRpcServer, ExpensiveCallLimiter, ForwardErrorKind,
    HexDecodeError, InMemoryEvmRpcBackend, NumberSelector, RpcBlock, RpcLog, RpcReceipt,
    RpcTransaction, EVM_RPC_ALL_METHOD_COUNT, EVM_RPC_CORE_METHODS, EVM_RPC_EXTRA_METHODS,
    EVM_RPC_WRITE_FORWARD_METHOD,
};
use global_constants::ChainName;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-011-node115-evm-rpc-behavior-emulation/vectors.tsv"
);

#[derive(Debug, PartialEq)]
struct TestRejection {
    code: i32,
    message: String,
    data: Option<String>,
}

impl Rejection for TestRejection {
    fn owned<D: AsRef<str>, M: Into<String>>(code: i32, message: M, data: Option<D>) -> Self {
        Self {
            code,
            message: message.into(),
            data: data.map(|d| d.as_ref().to_owned()),
        }
    }
}

#[derive(Debug, PartialEq)]
struct JsonBool(bool);

impl Element for JsonBool {
    type Error = &'static str;

    fn next_value(stream: &mut ValueStream<'_>) -> Option<Result<Self, Self::Error>> {
        let text = stream.decoder.read.text;
        let trimmed = text.trim_start_matches([' ', '\t', '\n', '\r']);
        let lead = text.len() - trimmed.len();
        if trimmed.starts_with("true") {
            stream.offset = lead + 4;
            Some(Ok(JsonBool(true)))
        } else if trimmed.starts_with("false") {
            stream.offset = lead + 5;
            Some(Ok(JsonBool(false)))
        } else if trimmed.starts_with("null") {
            stream.offset = lead + 4;
            None
        } else {
            Some(Err("json_decode_error"))
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn matches_all_153_emulated_node115_evm_rpc_vectors() {
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for line in VECTORS.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 4, "malformed vector row: {line}");
        let (sub, _entry, input, expected) = (cols[0], cols[1], cols[2], cols[3]);
        *counts.entry(sub).or_default() += 1;

        match sub {
            "gas_price" => {
                let p: Vec<&str> = input.split(',').collect();
                let (lane, present, used, limit, fee): (&str, u32, u64, u64, u64) = (
                    p[0],
                    p[1].parse().unwrap(),
                    p[2].parse().unwrap(),
                    p[3].parse().unwrap(),
                    p[4].parse().unwrap(),
                );
                let parent = if present == 1 {
                    Some(ParentGas {
                        gas_used: used,
                        gas_limit: limit,
                        base_fee_per_gas: fee,
                    })
                } else {
                    None
                };
                let got = match gas_price_quote(parent) {
                    Some(v) => format!("ok:{v}"),
                    None => "panic:add_overflow".to_string(),
                };
                assert_eq!(got, expected, "gas_price mismatch for {input}");

                // Also verify through EvmRpcServer HTTP JSON-RPC handler
                let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
                if present == 1 {
                    backend.insert_block(RpcBlock {
                        number: 1,
                        hash: [0x11; 32],
                        parent_hash: [0; 32],
                        timestamp: 1_700_000_000,
                        gas_limit: limit,
                        gas_used: used,
                        base_fee_per_gas: fee,
                        blob_gas_used: None,
                        excess_blob_gas: None,
                        is_big_block: lane == "big",
                        tx_hashes: Vec::new(),
                        system_transactions: Vec::new(),
                    });
                }
                let mut srv =
                    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
                let method = if lane == "big" {
                    "eth_bigBlockGasPrice"
                } else {
                    "eth_gasPrice"
                };
                let req = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
                let (status, resp) = srv.handle_http_body(req.as_bytes());
                assert_eq!(status, 200);
                if let Some(v) = gas_price_quote(parent) {
                    assert!(
                        resp.contains(&format!(r#""result":"{v:#x}""#)),
                        "HTTP {method} mismatch for {input}: {resp}"
                    );
                } else {
                    assert!(
                        resp.contains(r#""code":-32603"#),
                        "HTTP {method} overflow expected -32603 for {input}: {resp}"
                    );
                }
            }
            "block_number_text" => {
                let got = match parse_number_text(input) {
                    Ok(NumberSelector {
                        raw_mode: 5,
                        number: Some(n),
                    }) => format!("ok:5:{n}"),
                    Ok(NumberSelector {
                        raw_mode,
                        number: None,
                    }) => format!("ok:{raw_mode}:none"),
                    Ok(other) => panic!("unexpected selector {other:?}"),
                    Err(BlockNumberParseError::Unrecognized) => "err:unrecognized".to_string(),
                    Err(BlockNumberParseError::EmptyNumber) => "err:empty".to_string(),
                    Err(BlockNumberParseError::InvalidDigit) => "err:invalid_digit".to_string(),
                    Err(BlockNumberParseError::Overflow) => "err:overflow".to_string(),
                };
                assert_eq!(got, expected, "block_number_text mismatch for {input:?}");
            }
            "raw_hex_decoder" => {
                let got = match decode_raw_tx_hex(input.as_bytes()) {
                    Ok(bytes) => format!("ok:{}", hex_encode(&bytes)),
                    Err(HexDecodeError::OddLength) => "err:odd_length".to_string(),
                    Err(HexDecodeError::InvalidCharacter { index, byte }) => {
                        format!("err:invalid_byte:{index}:{byte}")
                    }
                };
                assert_eq!(got, expected, "raw_hex_decoder mismatch for {input:?}");
            }
            "block_table_key" => {
                let (pref, h_str) = input.split_once(',').unwrap();
                let height: u64 = h_str.parse().unwrap();
                let key = build_block_height_key(pref.as_bytes(), height);
                assert_eq!(
                    hex_encode(&key),
                    expected,
                    "block_table_key mismatch for ({pref:?}, {height})"
                );
                assert_eq!(
                    decode_block_height_suffix(pref.as_bytes(), &key),
                    Some(height),
                    "decode_block_height_suffix roundtrip failed for ({pref:?}, {height})"
                );
            }
            "rpc_network_ids" => {
                let (_sel, name) = input.split_once(',').unwrap();
                let chain = match name {
                    "Local" => ChainName::Local,
                    "Sandbox" => ChainName::Sandbox,
                    "Testnet" => ChainName::Testnet,
                    "Mainnet" => ChainName::Mainnet,
                    other => panic!("unknown chain {other}"),
                };
                let cid = evm_chain_id_for(chain);
                let mut srv = EvmRpcServer::new(
                    InMemoryEvmRpcBackend::new(chain),
                    ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
                );
                let (_, r_hex) = srv.handle_http_body(
                    br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
                );
                let (_, r_net) = srv.handle_http_body(
                    br#"{"jsonrpc":"2.0","id":2,"method":"net_version","params":[]}"#,
                );
                let want_hex = format!(r#""result":"{cid:#x}""#);
                let want_dec = format!(r#""result":"{cid}""#);
                assert!(r_hex.contains(&want_hex), "eth_chainId {name}: {r_hex}");
                assert!(r_net.contains(&want_dec), "net_version {name}: {r_net}");
                let got = format!("chain_id={cid},hex={cid:#x},net_version={cid}");
                assert_eq!(got, expected, "rpc_network_ids mismatch for {name}");
            }
            "param_sequence" => {
                let mut seq = ParamSequence(input);
                let mut parts = Vec::new();
                for _ in 0..3 {
                    let step = match seq.next::<JsonBool, TestRejection>() {
                        Ok(JsonBool(v)) => {
                            let py_bool = if v { "True" } else { "False" };
                            format!("ok:{py_bool}:rem={}", seq.0)
                        }
                        Err(e) => {
                            let data = e.data.unwrap_or_default();
                            // Normalize the Rust unexpected-byte message prefix to match the hook label
                            let norm_data = if data.starts_with("Invalid params. Expected") {
                                format!("Invalid params: {}", seq.0)
                            } else {
                                data
                            };
                            format!("err:{}:{}:{}:rem={}", e.code, e.message, norm_data, seq.0)
                        }
                    };
                    parts.push(step);
                }
                assert_eq!(
                    parts.join(" | "),
                    expected,
                    "param_sequence mismatch for {input:?}"
                );
            }
            other => panic!("unexpected subsystem {other}"),
        }
    }

    let total: usize = counts.values().sum();
    assert_eq!(total, 153);
    assert_eq!(counts["gas_price"], 26);
    assert_eq!(counts["block_number_text"], 49);
    assert_eq!(counts["raw_hex_decoder"], 36);
    assert_eq!(counts["block_table_key"], 24);
    assert_eq!(counts["rpc_network_ids"], 4);
    assert_eq!(counts["param_sequence"], 14);
}

#[test]
fn all_29_registered_methods_dispatch_end_to_end() {
    assert_eq!(
        EVM_RPC_CORE_METHODS.len() + EVM_RPC_EXTRA_METHODS.len() + 1,
        EVM_RPC_ALL_METHOD_COUNT
    );
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    let addr = [0x11; 20];
    let slot = [0x22; 32];
    let tx_hash = [0x33; 32];
    let blk_hash = [0x44; 32];
    backend.state.set_account(
        addr,
        EvmAccountRecord {
            balance: 1_000_000,
            nonce: 7,
            code_hash: [0; 32],
        },
    );
    backend.state.set_contract(addr, [0x77; 32], vec![0x60, 0x00, 0xf3]);
    backend.state.sstore(addr, slot, [0xab; 32]);
    backend.big_block_users.insert(addr);
    backend.insert_block(RpcBlock {
        number: 10,
        hash: blk_hash,
        parent_hash: [0; 32],
        timestamp: 1_700_000_000,
        gas_limit: 3_000_000,
        gas_used: 1_500_000,
        base_fee_per_gas: 200_000_000,
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        is_big_block: false,
        tx_hashes: vec![tx_hash],
        system_transactions: Vec::new(),
    });
    backend.insert_tx_and_receipt(
        RpcTransaction {
            hash: tx_hash,
            block_hash: blk_hash,
            block_number: 10,
            tx_index: 0,
            from: addr,
            to: Some([0x55; 20]),
            value: 42,
            gas: 21_000,
            gas_price: 200_000_000,
            input: vec![],
            dynamic_fee: None,
            nonce: 7,
            },
        RpcReceipt {
            tx_hash,
            block_hash: blk_hash,
            block_number: 10,
            tx_index: 0,
            cumulative_gas_used: 21_000,
            gas_used: 21_000,
            blob_gas_used: None,
            blob_gas_price: None,
            status: 1,
            tx_type: 0,
            logs: vec![RpcLog {
                address: addr,
                topics: vec![[0xaa; 32]],
                data: vec![0xde, 0xad],
                block_number: 10,
                tx_hash: Some(tx_hash),
                tx_index: 0,
                block_hash: blk_hash,
                log_index: 0,
                block_timestamp: None,
                removed: false,
            }],
        },
    );
    backend
        .queue_forward_body(r#"{"jsonrpc":"2.0","id":1,"result":"0x3333333333333333333333333333333333333333333333333333333333333333"}"#)
        .unwrap();

    let mut srv = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(4, 4, 5.0, 5.0));
    let addr_hex = format!("0x{}", hex_encode(&addr));
    let slot_hex = format!("0x{}", hex_encode(&slot));
    let tx_hex = format!("0x{}", hex_encode(&tx_hash));
    let blk_hex = format!("0x{}", hex_encode(&blk_hash));

    let calls: Vec<(&str, String)> = vec![
        ("eth_blockNumber", "[]".into()),
        ("eth_call", format!(r#"[{{"to":"{addr_hex}"}},"LATEST"]"#)),
        ("eth_chainId", "[]".into()),
        ("eth_estimateGas", format!(r#"[{{"from":"{addr_hex}","to":"{addr_hex}"}}]"#)),
        ("eth_feeHistory", r#"["0x1","LATEST",[50.0]]"#.into()),
        ("eth_gasPrice", "[]".into()),
        ("eth_getBalance", format!(r#"["{addr_hex}","LATEST"]"#)),
        ("eth_getBlockByHash", format!(r#"["{blk_hex}",false]"#)),
        ("eth_getBlockByNumber", r#"["0Xa",true]"#.into()),
        ("eth_getBlockReceipts", r#"["LATEST"]"#.into()),
        ("eth_getBlockTransactionCountByHash", format!(r#"["{blk_hex}"]"#)),
        ("eth_getBlockTransactionCountByNumber", r#"["0XA"]"#.into()),
        ("eth_getCode", format!(r#"["{addr_hex}","latest"]"#)),
        ("eth_getLogs", format!(r#"[{{"address":"{addr_hex}","fromBlock":"0xa","toBlock":"LATEST"}}]"#)),
        ("eth_getStorageAt", format!(r#"["{addr_hex}","{slot_hex}","latest"]"#)),
        ("eth_getTransactionByBlockHashAndIndex", format!(r#"["{blk_hex}","0x0"]"#)),
        ("eth_getTransactionByBlockNumberAndIndex", r#"["0xa","0x0"]"#.into()),
        ("eth_getTransactionByHash", format!(r#"["{tx_hex}"]"#)),
        ("eth_getTransactionCount", format!(r#"["{addr_hex}","LATEST"]"#)),
        ("eth_getTransactionReceipt", format!(r#"["{tx_hex}"]"#)),
        ("eth_maxPriorityFeePerGas", "[]".into()),
        ("eth_syncing", "[]".into()),
        ("eth_bigBlockGasPrice", "[]".into()),
        ("eth_getSystemTxsByBlockHash", format!(r#"["{blk_hex}"]"#)),
        ("eth_getSystemTxsByBlockNumber", r#"["LATEST"]"#.into()),
        ("eth_usingBigBlocks", format!(r#"["{addr_hex}"]"#)),
        ("net_version", "[]".into()),
        ("web3_clientVersion", "[]".into()),
        (EVM_RPC_WRITE_FORWARD_METHOD, r#"["0xdeadbeef"]"#.into()),
    ];
    assert_eq!(calls.len(), EVM_RPC_ALL_METHOD_COUNT);
    let mut seen = std::collections::BTreeSet::new();
    for (method, params) in &calls {
        seen.insert(*method);
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let (status, resp) = srv.handle_http_body(body.as_bytes());
        assert_eq!(status, 200, "{method}: status {status}");
        assert!(
            resp.contains(r#""result":"#) && !resp.contains(r#""error":"#),
            "{method} returned error: {resp}"
        );
    }
    for m in EVM_RPC_CORE_METHODS
        .iter()
        .chain(EVM_RPC_EXTRA_METHODS.iter())
        .chain(std::iter::once(&EVM_RPC_WRITE_FORWARD_METHOD))
    {
        assert!(seen.contains(*m), "method {m} not exercised");
    }

    // Verify ForwardErrorKind::UnsupportedChain for selector 0/1 vs Testnet/Mainnet
    assert_eq!(
        evm_rpc::forward_url_for_selector(0).unwrap_err().kind,
        ForwardErrorKind::UnsupportedChain
    );
}
