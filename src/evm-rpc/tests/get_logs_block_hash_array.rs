//! `eth_getLogs` filter `blockHash` in the 32-byte array form: the filter's
//! hash is the same B256 the single-hash readers and the BlockId object read
//! through #115 `0x298e150`, which accepts `[32 bytes]` as well as the hex
//! string. The filter admission only took the string, so the array form was
//! `-32602` here while `eth_getBlockReceipts [{"blockHash":[..]}]` resolved.

use evm_rpc::{
    parse_json, EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend, JsonVal, RpcBlock,
    RpcLog,
};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.insert_block(RpcBlock {
        number: 1,
        hash: [0xb1; 32],
        parent_hash: [0; 32],
        timestamp: 1_700_000_001,
        is_big_block: false,
        gas_limit: 0,
        gas_used: 0,
        base_fee_per_gas: 0,
        blob_gas_used: None,
        excess_blob_gas: None,
        tx_hashes: Vec::new(),
        system_transactions: Vec::new(),
    });
    backend.logs = vec![RpcLog {
        block_number: 1,
        block_hash: [0xb1; 32],
        tx_hash: Some([0x7a; 32]),
        tx_index: 0,
        log_index: 0,
        address: [0xa0; 20],
        topics: vec![[0x70; 32]],
        data: Vec::new(),
        block_timestamp: None,
        removed: false,
    }];
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(1, 1, 1.0, 1.0))
}

fn call(filter: &str) -> JsonVal {
    let body =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{filter}]}}"#);
    let (_, reply) = server().handle_http_body(body.as_bytes());
    parse_json(&reply).expect("reply JSON")
}

fn result_len(reply: &JsonVal) -> usize {
    reply
        .get_field("result")
        .and_then(JsonVal::as_array)
        .unwrap_or_else(|| panic!("expected result array, got {reply:?}"))
        .len()
}

fn error_code(reply: &JsonVal) -> Option<i64> {
    reply
        .get_field("error")
        .and_then(|error| error.get_field("code"))
        .and_then(|code| match code {
            JsonVal::Number(text) => text.parse().ok(),
            _ => None,
        })
}

#[test]
fn array_block_hash_resolves_like_the_hex_string() {
    let bytes = vec!["177"; 32].join(",");
    // The regression: this used to reply -32602 "Invalid params".
    assert_eq!(
        result_len(&call(&format!(r#"{{"blockHash":[{bytes}]}}"#))),
        1
    );
    // Hex-string control.
    let hex = format!("0x{}", "b1".repeat(32));
    assert_eq!(
        result_len(&call(&format!(r#"{{"blockHash":"{hex}"}}"#))),
        1
    );
    // A well-formed but unknown array hash is block-not-found, not invalid.
    let unknown = vec!["171"; 32].join(",");
    assert_eq!(
        error_code(&call(&format!(r#"{{"blockHash":[{unknown}]}}"#))),
        Some(-32001)
    );
    // Malformed arrays stay invalid params.
    let short = vec!["177"; 31].join(",");
    assert_eq!(
        error_code(&call(&format!(r#"{{"blockHash":[{short}]}}"#))),
        Some(-32602)
    );
    let mut bad = vec!["177"; 31];
    bad.push("256");
    assert_eq!(
        error_code(&call(&format!(r#"{{"blockHash":[{}]}}"#, bad.join(",")))),
        Some(-32602)
    );
}

/// After the first 32 bytes the shared reader probes for an extra byte.
/// The integer 256 consumes its token without yielding a byte. A nested
/// value leaves its opener in front of the closing bracket check.
#[test]
fn filter_hash_requires_the_end_of_the_array_after_the_probe() {
    let bytes = ["177"; 32].join(",");
    assert_eq!(
        result_len(&call(&format!(r#"{{"blockHash":[{bytes},256]}}"#))),
        1
    );
    for suffix in ["255", "[]", "{}", "256,0"] {
        let filter = format!(r#"{{"blockHash":[{bytes},{suffix}]}}"#);
        assert_eq!(error_code(&call(&filter)), Some(-32602), "{filter}");
    }
    for bound in ["fromBlock", "toBlock"] {
        let filter = format!(r#"{{"blockHash":[{bytes}],"{bound}":"0x1"}}"#);
        assert_eq!(error_code(&call(&filter)), Some(-32602), "{filter}");
    }
}
