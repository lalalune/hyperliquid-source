use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn estimate(params: &str) -> String {
    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_estimateGas","params":{params}}}"#
    );
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

#[test]
fn estimate_gas_resolves_block_parameter() {
    let to = format!("0x{}", "22".repeat(20));

    // Absent and valid block selectors keep estimating as before.
    for params in [
        format!(r#"[{{"to":"{to}"}}]"#),
        format!(r#"[{{"to":"{to}"}},"latest"]"#),
        format!(r#"[{{"to":"{to}"}},"0x10"]"#),
    ] {
        let response = estimate(&params);
        assert!(response.contains(r#""result":"0x5208""#), "got {response}");
    }

    // A malformed selector, an unknown block hash, or a non-string selector
    // must error like eth_call instead of silently estimating at latest.
    let unknown_hash = format!("0x{}", "ab".repeat(32));
    for params in [
        format!(r#"[{{"to":"{to}"}},"notablock"]"#),
        format!(r#"[{{"to":"{to}"}},"{unknown_hash}"]"#),
        format!(r#"[{{"to":"{to}"}},123]"#),
    ] {
        let response = estimate(&params);
        assert!(response.contains(r#""code":-32602"#), "got {response}");
    }
}
