//! #115 decodes the block argument of the account reads and `eth_call` and then
//! ignores it (RE-012-i11361-simulation-context): objects and unknown blocks are
//! accepted, malformed selectors are invalid params (issue #18727).

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

/// Each method's parameters with `block` in its place.
fn requests(block: &str) -> Vec<(&'static str, String)> {
    let a = format!(r#""0x{}""#, "11".repeat(20));
    vec![
        ("eth_getBalance", format!("[{a},{block}]")),
        ("eth_getCode", format!("[{a},{block}]")),
        ("eth_getTransactionCount", format!("[{a},{block}]")),
        ("eth_getStorageAt", format!(r#"[{a},"0x0",{block}]"#)),
        ("eth_getStorageAt", format!(r#"{{"address":{a},"index":"0x0","blockId":{block}}}"#)),
        ("eth_call", format!(r#"[{{"to":{a}}},{block}]"#)),
    ]
}

#[test]
fn well_formed_blocks_are_accepted_known_or_not() {
    let hash = "ab".repeat(32);
    for block in [
        "null".to_string(),
        r#""latest""#.to_string(),
        r#""0x5""#.to_string(),
        format!(r#""0x{hash}""#),
        format!(r#"{{"blockHash":"0x{hash}"}}"#),
        format!(r#"{{"blockHash":"0x{hash}","requireCanonical":true}}"#),
        format!(r#"{{"requireCanonical":false,"blockHash":"0x{hash}"}}"#),
        r#"{"blockNumber":"0x5"}"#.to_string(),
    ] {
        for (method, params) in requests(&block) {
            let response = call(method, &params);
            assert!(response.contains(r#""result":"#), "{method} {params}: {response}");
        }
    }
}

#[test]
fn malformed_blocks_are_invalid_params() {
    let hash = "ab".repeat(32);
    for block in [
        "5".to_string(),
        "{}".to_string(),
        r#""0xzz""#.to_string(),
        r#"{"blockHash":"0xab"}"#.to_string(),
        format!(r#"{{"blockHash":"0x{hash}","requireCanonical":null}}"#),
        format!(r#"{{"blockHash":"0x{hash}","blockNumber":"0x5"}}"#),
        r#"{"blockNumber":"0x5","requireCanonical":true}"#.to_string(),
    ] {
        for (method, params) in requests(&block) {
            let response = call(method, &params);
            assert!(response.contains(r#""code":-32602"#), "{method} {params}: {response}");
        }
    }
}
