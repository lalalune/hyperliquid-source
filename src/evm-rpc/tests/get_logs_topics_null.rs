//! `eth_getLogs` with `"topics": null`: a null optional filter member is absent, as
//! `admit_log_filter` already treats a null `address`, `fromBlock`/`toBlock` and
//! `blockHash`. Clients that serialize unset optional fields as null must get the
//! unfiltered logs, not `-32602 Invalid params`.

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

#[test]
fn null_topics_is_an_absent_topic_filter() {
    // The regression: this used to reply -32602 "Invalid params".
    assert_eq!(
        result_len(&call(
            r#"{"fromBlock":"0x1","toBlock":"0x1","topics":null}"#
        )),
        1
    );
    // The already-accepted null siblings and the positional null keep working.
    assert_eq!(
        result_len(&call(
            r#"{"fromBlock":"0x1","toBlock":"0x1","address":null,"topics":[null]}"#
        )),
        1
    );
    assert_eq!(result_len(&call(r#"{"fromBlock":"0x1","toBlock":"0x1"}"#)), 1);
    // A non-array, non-null topics is still invalid params.
    let reply = call(r#"{"fromBlock":"0x1","toBlock":"0x1","topics":"0x70"}"#);
    let error = reply.get_field("error").expect("error reply");
    assert_eq!(
        error.get_field("message").and_then(JsonVal::as_str),
        Some("Invalid params")
    );
}
