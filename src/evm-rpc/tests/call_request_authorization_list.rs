//! #115 `Vec<SignedAuthorization>::deserialize` (`0x1e37810 -> 0x26874f0 ->
//! 0x1e24f80`, flattened `Authorization` at `0x26fb120`):
//! - Required fields: `chainId` (`U256`), `address` (`Address`), `nonce` (`u64`),
//!   `r` (`U256`), `s` (`U256`), and at least one non-null `yParity` or `v` (`u64`).
//! - Duplicate known fields are rejected (`0x2e31fb0` / `0x26fb6d8`).
//! - Unknown fields are ignored (`0x26fb399 -> 0x21d8eb0` `IgnoredAny`).

use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[{params}]}}"#);
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

fn valid_auth_json() -> String {
    let addr = format!("0x{}", "11".repeat(20));
    format!(
        r#"{{"chainId":"0x3e7","address":"{addr}","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x2"}}"#
    )
}

#[test]
fn malformed_authorization_list_is_invalid_params() {
    let to = format!("0x{}", "22".repeat(20));
    let addr = format!("0x{}", "11".repeat(20));
    let over_padded_addr = format!("0x00{}", "11".repeat(20));
    let valid = valid_auth_json();
    for auth in [
        r#""bogus""#.to_string(),
        "123".to_string(),
        "true".to_string(),
        "{}".to_string(),
        "[null]".to_string(),
        "[123]".to_string(),
        r#"["0x1234"]"#.to_string(),
        "[[]]".to_string(),
        // Empty object is NOT a SignedAuthorization (issue #19359).
        "[{}]".to_string(),
        format!("[{valid},null]"),
        // Missing required fields.
        format!(r#"[{{"address":"{addr}","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","yParity":"0x0","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x0","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x0","yParity":null,"v":null,"r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x0","yParity":"0x0","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x0","yParity":"0x0","r":"0x1"}}]"#),
        // Duplicate fields.
        format!(r#"[{{"chainId":"0x1","chainId":"0x1","address":"{addr}","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x0","yParity":"0x0","yParity":"0x1","r":"0x1","s":"0x2"}}]"#),
        // Bad field values (over-padded address, >u64 nonce/yParity, bad hex).
        format!(r#"[{{"chainId":"0x1","address":"{over_padded_addr}","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x10000000000000000","yParity":"0x0","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x0","yParity":"0x10000000000000000","r":"0x1","s":"0x2"}}]"#),
        format!(r#"[{{"chainId":"0x1","address":"{addr}","nonce":"0x0","yParity":"0x0","r":"0xzz","s":"0x2"}}]"#),
    ] {
        let params = format!(r#"{{"to":"{to}","authorizationList":{auth}}}"#);
        for method in ["eth_estimateGas", "eth_call"] {
            let response = call(method, &params);
            assert!(
                response.contains(r#""code":-32602"#),
                "{method} {params}: {response}"
            );
        }
    }
}

#[test]
fn well_formed_node115_authorization_list_works() {
    let to = format!("0x{}", "22".repeat(20));
    let addr_hex = "11".repeat(20);
    let addr_arr = format!("{:?}", [0x11u8; 20]);
    let big_chain_id = format!("0x1{}", "0".repeat(32)); // > u128, fits U256 (#115 0x1fd2600 -> 0x29fe3b0)

    // One valid authorization object: 21_000 + 25_000 = 46_000 (0xb3b0).
    for auth in [
        format!("[{}]", valid_auth_json()),
        // `v` alias (#115 0x1e2518f / 0x26876a1), unknown field ignored (0x26fb399),
        // U256 chainId, 20B array address, numeric/decimal ruint quantities.
        format!(
            r#"[{{"chainId":"{big_chain_id}","address":{addr_arr},"nonce":0,"v":27,"r":"1","s":2,"extra":"ignored"}}]"#
        ),
        // Both yParity and v present (0x26876aa prefers yParity), optional-0x address.
        format!(
            r#"[{{"chainId":999,"address":"{addr_hex}","nonce":"0x","yParity":1,"v":null,"r":"0x","s":"0x02"}}]"#
        ),
    ] {
        let params = format!(r#"{{"to":"{to}","authorizationList":{auth}}}"#);
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0xb3b0""#), "{params}: {response}");
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "{params}: {response}");
    }

    for auth in ["null", "[]"] {
        let params = format!(r#"{{"to":"{to}","authorizationList":{auth}}}"#);
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0x5208""#), "got {response}");
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "got {response}");
    }
}
