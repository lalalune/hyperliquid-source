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
fn array_form_call_request_is_read_in_field_order() {
    let to = format!("0x{}", "22".repeat(20));
    // Field order of hl-node RawCallRequest: from, to, gas, gasPrice,
    // maxFeePerGas, maxPriorityFeePerGas, value, data, input, nonce,
    // chainId, type, accessList. Trailing fields may be omitted, like the
    // account/block override array forms.
    let params = format!(r#"[null,"{to}"]"#);
    let response = call("eth_call", &params);
    assert!(
        response.contains(r#""result":"0x""#),
        "eth_call: {response}"
    );
    let response = call("eth_estimateGas", &params);
    assert!(
        response.contains(r#""result":"0x5208""#),
        "estimate: {response}"
    );

    // data at index 7 is charged like the object form (4 nonzero bytes).
    let params = format!(r#"[null,"{to}",null,null,null,null,null,"0x01020304"]"#);
    let response = call("eth_estimateGas", &params);
    assert!(
        response.contains(r#""result":"0x52a8""#),
        "data: {response}"
    );

    // accessList at index 12 is counted like the object form.
    let account = format!("0x{}", "11".repeat(20));
    let params = format!(
        r#"[null,"{to}",null,null,null,null,null,null,null,null,null,null,[{{"address":"{account}","storageKeys":[]}}]]"#
    );
    let response = call("eth_estimateGas", &params);
    assert!(
        response.contains(r#""result":"0x5b68""#),
        "accessList: {response}"
    );
}

#[test]
fn malformed_array_form_call_request_is_invalid() {
    let to = format!("0x{}", "22".repeat(20));
    let cases = [
        // More than the 13 RawCallRequest fields.
        format!(r#"[null,"{to}",null,null,null,null,null,null,null,null,null,null,null,null]"#),
        // Typed fields are Option<String>: a numeric `to` is not a string.
        "[null,123]".to_string(),
        // accessList is Option<Vec<..>>: a string is not a list.
        format!(r#"[null,"{to}",null,null,null,null,null,null,null,null,null,null,"bogus"]"#),
        // Differing data/input aliases stay invalid in array form too.
        format!(r#"[null,"{to}",null,null,null,null,null,"0x01","0x02"]"#),
    ];
    for params in cases {
        for method in ["eth_call", "eth_estimateGas"] {
            let response = call(method, &params);
            assert!(
                response.contains(r#""code":-32602"#),
                "{method} {params}: {response}"
            );
        }
    }
}
