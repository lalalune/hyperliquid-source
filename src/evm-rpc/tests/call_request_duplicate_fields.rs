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

#[test]
fn repeated_to_or_from_is_invalid_params() {
    // `get_field` is last-wins: `{"to":addr,"to":null}` estimated as a
    // contract creation (0xcf08) and the reverse order as a plain call
    // (0x5208), silently dropping the first `to`. The typed hl-node
    // `RawCallRequest` rejects a repeated known field instead.
    let addr = format!("0x{}", "22".repeat(20));
    let other = format!("0x{}", "33".repeat(20));
    for params in [
        format!(r#"{{"to":"{addr}","to":null}}"#),
        format!(r#"{{"to":null,"to":"{addr}"}}"#),
        format!(r#"{{"to":"{addr}","to":"{addr}"}}"#),
        format!(r#"{{"from":"{addr}","from":"{other}","to":"{addr}"}}"#),
    ] {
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
fn repeated_authorization_list_is_invalid_params() {
    // Only the last list was counted: one authorization followed by an
    // empty list estimated 21_000 instead of 46_000, dropping the
    // 25_000-per-authorization intrinsic gas.
    let addr = format!("0x{}", "22".repeat(20));
    for params in [
        format!(r#"{{"to":"{addr}","authorizationList":[{{}}],"authorizationList":[]}}"#),
        format!(r#"{{"to":"{addr}","authorizationList":[],"authorizationList":[{{}}]}}"#),
    ] {
        let response = call("eth_estimateGas", &params);
        assert!(
            response.contains(r#""code":-32602"#),
            "{params}: {response}"
        );
    }
}

#[test]
fn single_fields_are_unchanged() {
    let addr = format!("0x{}", "22".repeat(20));
    // Plain call, empty create, and one authorization (21_000 + 25_000).
    for (params, expected) in [
        (format!(r#"{{"from":"{addr}","to":"{addr}"}}"#), "0x5208"),
        (r#"{"to":null}"#.to_string(), "0xcf08"),
        (
            format!(r#"{{"to":"{addr}","authorizationList":[{{"chainId":"0x3e7","address":"{addr}","nonce":"0x0","yParity":"0x0","r":"0x1","s":"0x2"}}]}}"#),
            "0xb3b0",
        ),
        (
            format!(r#"{{"to":"{addr}","authorizationList":null}}"#),
            "0x5208",
        ),
    ] {
        let response = call("eth_estimateGas", &params);
        assert!(
            response.contains(&format!(r#""result":"{expected}""#)),
            "{params}: {response}"
        );
    }
    let response = call("eth_call", &format!(r#"{{"from":"{addr}","to":"{addr}"}}"#));
    assert!(response.contains(r#""result":"0x""#), "got {response}");
}
