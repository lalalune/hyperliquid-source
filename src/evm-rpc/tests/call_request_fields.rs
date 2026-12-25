use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[{params}]}}"#
    );
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

#[test]
fn malformed_typed_call_fields_are_invalid_params() {
    // Target readers: from/to are the 20-byte fixed-bytes address value
    // (reader 0x298e150 also takes the byte-array form), gas/value/fee
    // caps are quantities for the #115 Quantity reader (decimal text and
    // JSON unsigned integers included, not only strict 0x strings).
    // A legacy gasPrice combined with dynamic-fee caps and a priority cap
    // above the fee cap are rejected. Ignoring them simulated a different
    // request: each of these returned "0x" / a 21_000 estimate.
    let to = format!("0x{}", "22".repeat(20));
    for params in [
        format!(r#"{{"to":"{to}","value":"0xzz"}}"#),
        format!(r#"{{"from":"0x1234","to":"{to}"}}"#),
        r#"{"to":"0xzz"}"#.to_string(),
        format!(r#"{{"to":"{to}","gas":"0x10000000000000000"}}"#),
        format!(r#"{{"to":"{to}","gasPrice":"0x1","maxFeePerGas":"0x2"}}"#),
        format!(
            r#"{{"to":"{to}","maxFeePerGas":"0x1","maxPriorityFeePerGas":"0x2"}}"#
        ),
        format!(r#"{{"to":"{to}","value":"0x1","value":"0x2"}}"#),
    ] {
        for method in ["eth_call", "eth_estimateGas"] {
            let response = call(method, &params);
            assert!(
                response.contains(r#""code":-32602"#),
                "{method} {params}: {response}"
            );
        }
    }
}

#[test]
fn valid_typed_call_fields_still_work() {
    let from = format!("0x{}", "11".repeat(20));
    let to = format!("0x{}", "22".repeat(20));
    for params in [
        format!(
            r#"{{"from":"{from}","to":"{to}","gas":"0x5208","value":"0x0","maxFeePerGas":"0x2","maxPriorityFeePerGas":"0x1"}}"#
        ),
        format!(r#"{{"to":"{to}","gasPrice":"0x1","value":null}}"#),
        // Quantity-reader forms: decimal text and a JSON unsigned integer.
        format!(r#"{{"to":"{to}","gas":"21000","value":"1000"}}"#),
        format!(r#"{{"to":"{to}","value":1000}}"#),
        // Fixed-bytes reader form: 20-byte array address.
        format!(
            r#"{{"from":[{}],"to":"{to}"}}"#,
            vec!["17"; 20].join(",")
        ),
        format!(r#"{{"from":null,"to":"{to}"}}"#),
    ] {
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0x5208""#), "got {response}");
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "got {response}");
    }
    // Absent/null `to` is still a create: 21_000 + 32_000 = 0xcf08.
    for params in ["{}", r#"{"to":null}"#] {
        let response = call("eth_estimateGas", params);
        assert!(response.contains(r#""result":"0xcf08""#), "got {response}");
    }
}
