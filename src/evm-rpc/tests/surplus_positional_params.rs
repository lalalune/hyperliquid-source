//! Surplus positional params are invalid params for the three methods
//! #19157 did not cover: `eth_feeHistory` (3 declared arguments),
//! `eth_getLogs` (1) and `eth_sendRawTransaction` (1). The hl-node typed
//! visitors reject "too many parameters" (`http_server/evm_rpc_views.rs`,
//! `http_server/evm_call.rs` `visit_seq`); these handlers used to read
//! only their needed prefix and silently succeed (issue #19187).

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200, "{method} {params}");
    response
}

#[test]
fn surplus_positional_params_are_invalid_params() {
    for (method, params) in [
        ("eth_feeHistory", r#"["0x1","latest",null,0]"#),
        ("eth_feeHistory", r#"["0x0","latest",null,"extra"]"#),
        ("eth_getLogs", r#"[{},0]"#),
        ("eth_getLogs", r#"[{"fromBlock":"latest"},"extra"]"#),
        ("eth_sendRawTransaction", r#"["0x00",0]"#),
        ("eth_sendRawTransaction", r#"["0x00","extra"]"#),
    ] {
        let response = call(method, params);
        assert!(
            response.contains(r#""code":-32602"#),
            "{method} {params}: {response}"
        );
    }
}

#[test]
fn in_arity_and_named_params_are_unchanged() {
    // Zero-count fee history short-circuits to the empty result.
    let response = call("eth_feeHistory", r#"["0x0","latest",null]"#);
    assert!(response.contains(r#""result":"#), "{response}");
    let response = call(
        "eth_feeHistory",
        r#"{"blockCount":"0x0","newestBlock":"latest"}"#,
    );
    assert!(response.contains(r#""result":"#), "{response}");
    // In-arity and named getLogs reach admission: an unknown blockHash
    // is block-not-found (-32001), not an arity refusal.
    let hash = format!("0x{}", "00".repeat(32));
    for params in [
        format!(r#"[{{"blockHash":"{hash}"}}]"#),
        format!(r#"{{"filter":{{"blockHash":"{hash}"}}}}"#),
    ] {
        let response = call("eth_getLogs", &params);
        assert!(response.contains(r#""code":-32001"#), "{params}: {response}");
    }
}
