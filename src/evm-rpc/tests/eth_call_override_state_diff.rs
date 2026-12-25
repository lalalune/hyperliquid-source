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
fn state_and_state_diff_together_report_the_account() {
    let to = format!("0x{}", "22".repeat(20));
    // Mixed-case key: #115 reports the parsed account, lowercase with 0x.
    let account = "0xAbCdEf09090909090909090909090909090909Fe";
    let message = "account 0xabcdef09090909090909090909090909090909fe \
                   has both 'state' and 'stateDiff'";
    let cases = [
        // eth_call: both maps present, object form.
        (
            "eth_call",
            format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"state":{{}},"stateDiff":{{}}}}}}"#),
        ),
        // eth_estimateGas: both maps present, array form.
        (
            "eth_estimateGas",
            format!(r#"{{"to":"{to}"}},"latest",{{"{account}":[null,null,null,{{}},{{}}]}}"#),
        ),
    ];
    for (method, params) in cases {
        let response = call(method, &params);
        assert!(response.contains(r#""code":-32602"#), "{method} {params}: {response}");
        assert!(response.contains(message), "{method} {params}: {response}");
    }
}

#[test]
fn malformed_or_single_storage_override_is_unchanged() {
    let to = format!("0x{}", "22".repeat(20));
    let account = format!("0x{}", "11".repeat(20));
    // A malformed slot is refused by the reader before the apply refusal,
    // so it keeps the general invalid-params text.
    let params = format!(
        r#"{{"to":"{to}"}},"latest",{{"{account}":{{"state":{{"0x5":"0x6"}},"stateDiff":{{}}}}}}"#
    );
    let response = call("eth_call", &params);
    assert!(response.contains(r#""code":-32602"#), "got {response}");
    assert!(response.contains("Invalid params"), "got {response}");
    assert!(!response.contains("has both"), "got {response}");

    // Either map alone, and a null other map, still work.
    for change in [r#"{"state":{}}"#, r#"{"stateDiff":{}}"#, r#"{"state":{},"stateDiff":null}"#] {
        let params = format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{change}}}"#);
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "{change}: {response}");
    }
}
