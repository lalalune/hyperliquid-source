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
fn malformed_authorization_list_is_invalid_params() {
    // `eth_estimateGas` charges 25_000 intrinsic gas per authorizationList
    // entry without looking at the entries, and `eth_call` never looks at
    // the field at all: a non-array list, or entries that cannot be an
    // EIP-7702 authorization object, silently succeeded (and were charged
    // for in the estimate) instead of replying invalid params like the
    // sibling accessList parser.
    let to = format!("0x{}", "22".repeat(20));
    for auth in [
        r#""bogus""#,
        "123",
        "true",
        "{}",
        "[null]",
        "[123]",
        r#"["0x1234"]"#,
        "[[]]",
        "[{},null]",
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
fn well_formed_authorization_list_still_works() {
    let to = format!("0x{}", "22".repeat(20));
    // One authorization object: 21_000 + 25_000 intrinsic gas.
    let params = format!(r#"{{"to":"{to}","authorizationList":[{{}}]}}"#);
    let response = call("eth_estimateGas", &params);
    assert!(response.contains(r#""result":"0xb3b0""#), "got {response}");
    let response = call("eth_call", &params);
    assert!(response.contains(r#""result":"0x""#), "got {response}");

    for auth in ["null", "[]"] {
        let params = format!(r#"{{"to":"{to}","authorizationList":{auth}}}"#);
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0x5208""#), "got {response}");
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "got {response}");
    }
}
