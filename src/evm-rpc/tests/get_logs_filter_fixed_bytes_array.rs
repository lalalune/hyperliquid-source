//! `eth_getLogs` filter set entries in the fixed-bytes array form: the
//! filter visitor `0x26e6df0` reads `address` as
//! `ValueOrArray<Option<Address>>` and each topic position as
//! `ValueOrArray<Option<B256>>`, and the #115 fixed-bytes readers
//! (`0x298e150` for B256) accept `[N bytes]` as well as the hex string —
//! the same form the single-hash methods, the BlockId object, the filter
//! `blockHash` and the state-override fixed fields already take. The
//! admission only took strings inside the sets, so
//! `{"address":[[160,...]],"topics":[[[112,...]]]}` was `-32602` while
//! the hex-string spelling of the same filter resolved.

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
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getLogs","params":[{filter}]}}"#);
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
fn array_form_set_entries_resolve_like_the_hex_strings() {
    let addr = vec!["160"; 20].join(",");
    let topic = vec!["112"; 32].join(",");
    // The regression: these used to reply -32602 "Invalid params".
    assert_eq!(
        result_len(&call(&format!(r#"{{"address":[[{addr}]]}}"#))),
        1
    );
    assert_eq!(
        result_len(&call(&format!(r#"{{"topics":[[[{topic}]]]}}"#))),
        1
    );
    assert_eq!(
        result_len(&call(&format!(
            r#"{{"address":[[{addr}]],"topics":[[[{topic}]]]}}"#
        ))),
        1
    );
    // Mixed set: array form beside the hex string, same distinct value.
    let addr_hex = format!("0x{}", "a0".repeat(20));
    assert_eq!(
        result_len(&call(&format!(r#"{{"address":["{addr_hex}",[{addr}]]}}"#))),
        1
    );
    // A well-formed but non-matching array entry matches nothing.
    let other = vec!["161"; 20].join(",");
    assert_eq!(
        result_len(&call(&format!(r#"{{"address":[[{other}]]}}"#))),
        0
    );
    // Malformed arrays stay invalid params: wrong length, byte > 255.
    let short = vec!["160"; 19].join(",");
    assert_eq!(
        error_code(&call(&format!(r#"{{"address":[[{short}]]}}"#))),
        Some(-32602)
    );
    let mut bad = vec!["112"; 31];
    bad.push("256");
    assert_eq!(
        error_code(&call(&format!(r#"{{"topics":[[[{}]]]}}"#, bad.join(",")))),
        Some(-32602)
    );
}
