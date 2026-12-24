use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn call(method: &str, err: &str) -> String {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    if method == "eth_call" {
        backend.call_result_override = Some(Err(err.to_string()));
    } else {
        backend.estimate_gas_override = Some(Err(err.to_string()));
    }
    let mut server = EvmRpcServer::new(backend, ExpensiveCallLimiter::new(2, 2, 5.0, 5.0));
    let to = format!("0x{}", "22".repeat(20));
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[{{"to":"{to}"}}]}}"#
    );
    let (status, response) = server.handle_http_body(body.as_bytes());
    assert_eq!(status, 200);
    response
}

#[test]
fn revert_is_code_3_with_revert_data_not_server_error() {
    // Solidity Error(string) reason: code 3, reason in message, and the
    // ABI-encoded revert bytes in `data` for clients to decode.
    for method in ["eth_call", "eth_estimateGas"] {
        let response = call(
            method,
            "execution reverted: ERC20: transfer amount exceeds balance",
        );
        assert!(response.contains(r#""code":3"#), "got {response}");
        assert!(
            response.contains(
                r#""message":"execution reverted: ERC20: transfer amount exceeds balance""#
            ),
            "got {response}"
        );
        assert!(
            response.contains(r#""data":"0x08c379a0"#),
            "got {response}"
        );
        assert!(!response.contains("-32000"), "got {response}");
    }

    // Bare revert(): code 3 with empty revert data.
    let response = call("eth_call", "execution reverted");
    assert!(
        response.contains(r#""code":3,"message":"execution reverted","data":"0x""#),
        "got {response}"
    );

    // Raw revert bytes (Panic(uint256) here) pass through in `data`.
    let panic = format!("0x4e487b71{:064x}", 0x11u64);
    let response = call("eth_estimateGas", &format!("execution reverted: {panic}"));
    assert!(response.contains(r#""code":3"#), "got {response}");
    assert!(
        response.contains(&format!(r#""data":"{panic}""#)),
        "got {response}"
    );

    // Non-revert execution failures keep the -32000 server-error shape.
    let response = call("eth_call", "out of gas");
    assert!(
        response.contains(r#""code":-32000,"message":"out of gas""#),
        "got {response}"
    );
    assert!(!response.contains(r#""data""#), "got {response}");
}
