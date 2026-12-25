//! `eth_getLogs` filter arrays containing `null`: the #115 filter visitor
//! `0x26e6df0` reads `address` as `ValueOrArray<Option<Address>>` and each
//! topic position as `ValueOrArray<Option<B256>>`, and the alloy
//! `FilterSet` conversion treats an array containing a `null` as a wildcard
//! (empty set). Non-null entries are still decoded, so a malformed one
//! stays invalid params.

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

const OTHER_ADDR: &str = "0x1111111111111111111111111111111111111111";
const OTHER_TOPIC: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn null_entries_in_filter_arrays_are_wildcards() {
    // A non-matching address/topic alone filters the log out.
    assert_eq!(
        result_len(&call(&format!(
            r#"{{"fromBlock":"0x1","toBlock":"0x1","address":["{OTHER_ADDR}"]}}"#
        ))),
        0
    );
    assert_eq!(
        result_len(&call(&format!(
            r#"{{"fromBlock":"0x1","toBlock":"0x1","topics":[["{OTHER_TOPIC}"]]}}"#
        ))),
        0
    );
    // Adding a null entry makes that set a wildcard, in either order.
    for filter in [
        format!(r#"{{"fromBlock":"0x1","toBlock":"0x1","address":["{OTHER_ADDR}",null]}}"#),
        format!(r#"{{"fromBlock":"0x1","toBlock":"0x1","address":[null,"{OTHER_ADDR}"]}}"#),
        r#"{"fromBlock":"0x1","toBlock":"0x1","address":[null]}"#.to_owned(),
        format!(r#"{{"fromBlock":"0x1","toBlock":"0x1","topics":[["{OTHER_TOPIC}",null]]}}"#),
        format!(r#"{{"fromBlock":"0x1","toBlock":"0x1","topics":[[null,"{OTHER_TOPIC}"]]}}"#),
        r#"{"fromBlock":"0x1","toBlock":"0x1","topics":[[null]]}"#.to_owned(),
    ] {
        assert_eq!(result_len(&call(&filter)), 1, "filter {filter}");
    }
    // A malformed non-null entry is still invalid params, null or not.
    for filter in [
        r#"{"fromBlock":"0x1","toBlock":"0x1","address":[null,"0x00"]}"#,
        r#"{"fromBlock":"0x1","toBlock":"0x1","topics":[[null,"0x00"]]}"#,
    ] {
        let reply = call(filter);
        let error = reply.get_field("error").expect("error reply");
        assert_eq!(
            error.get_field("message").and_then(JsonVal::as_str),
            Some("Invalid params"),
            "filter {filter}"
        );
    }
}
