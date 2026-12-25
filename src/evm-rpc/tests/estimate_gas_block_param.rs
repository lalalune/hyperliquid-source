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
fn estimate_gas_decodes_and_ignores_the_block_parameter() {
    let to = format!("0x{}", "22".repeat(20));

    let unknown_hash = format!("0x{}", "ab".repeat(32));

    // #115 decodes the block and never reads it (RE-012-i11361-simulation-context), so
    // null, a future height and an unknown hash estimate like an absent block.
    for params in [
        format!(r#"[{{"to":"{to}"}}]"#),
        format!(r#"[{{"to":"{to}"}},"latest"]"#),
        format!(r#"[{{"to":"{to}"}},"0x10"]"#),
        format!(r#"[{{"to":"{to}"}},null]"#),
        format!(r#"[{{"to":"{to}"}},"{unknown_hash}"]"#),
        format!(r#"[{{"to":"{to}"}},{{"blockNumber":"0x10"}}]"#),
        format!(r#"[{{"to":"{to}"}},{{"blockHash":"{unknown_hash}","requireCanonical":true}}]"#),
    ] {
        let response = estimate(&params);
        assert!(response.contains(r#""result":"0x5208""#), "got {response}");
    }

    // A value that is no BlockId is invalid params.
    for params in [
        format!(r#"[{{"to":"{to}"}},"notablock"]"#),
        format!(r#"[{{"to":"{to}"}},123]"#),
        format!(r#"[{{"to":"{to}"}},{{}}]"#),
        format!(r#"[{{"to":"{to}"}},{{"blockNumber":"0x1","blockHash":null}}]"#),
        format!(r#"[{{"to":"{to}"}},{{"blockHash":"{unknown_hash}","requireCanonical":null}}]"#),
    ] {
        let response = estimate(&params);
        assert!(response.contains(r#""code":-32602"#), "got {response}");
    }
}
