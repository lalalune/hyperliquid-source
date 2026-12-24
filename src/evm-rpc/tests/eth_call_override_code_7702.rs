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
fn malformed_eip7702_override_code_is_invalid() {
    let to = format!("0x{}", "22".repeat(20));
    let account = format!("0x{}", "11".repeat(20));
    let version_one = format!("0xef0101{}", "33".repeat(20));
    // Code and texts of #115's 0x2a2ffe0 (RE-012-i11361-state-overrides).
    let length = "Invalid bytecode: Eip7702 is not 23 bytes long";
    let version = "Invalid bytecode: Unsupported Eip7702 version.";
    let cases = [
        // eth_call: truncated designator, hex form.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"code":"0xef01"}}}}"#), length),
        // eth_call: 23 bytes but version 1.
        ("eth_call", format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"code":"{version_one}"}}}}"#), version),
        // eth_estimateGas: truncated designator, byte-array form.
        ("eth_estimateGas", format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"code":[239,1,0]}}}}"#), length),
    ];
    for (method, params, message) in cases {
        let response = call(method, &params);
        assert!(response.contains(r#""code":-32602"#), "{method} {params}: {response}");
        assert!(response.contains(message), "{method} {params}: {response}");
    }
}

#[test]
fn ordinary_and_well_formed_override_code_still_work() {
    let to = format!("0x{}", "22".repeat(20));
    let account = format!("0x{}", "11".repeat(20));
    let designator = format!("0xef0100{}", "33".repeat(20));
    // Ordinary bytecode and a well-formed `ef0100` + address designator.
    for code in ["0x6001600055".to_string(), designator] {
        let params = format!(r#"{{"to":"{to}"}},"latest",{{"{account}":{{"code":"{code}"}}}}"#);
        let response = call("eth_call", &params);
        assert!(response.contains(r#""result":"0x""#), "got {response}");
    }
}
