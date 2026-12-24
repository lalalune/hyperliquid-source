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
fn differing_data_and_input_are_invalid_params() {
    // `data` and `input` alias the same calldata (hl-node evm_call.rs
    // parse_sim_params rejects differing bytes). Silently preferring `data`
    // estimated this ERC-20-shaped payload as a plain 21_000 transfer.
    let to = format!("0x{}", "22".repeat(20));
    let params = format!(r#"{{"to":"{to}","data":"0x","input":"0xa9059cbb"}}"#);
    for method in ["eth_estimateGas", "eth_call"] {
        let response = call(method, &params);
        assert!(response.contains(r#""code":-32602"#), "{method}: {response}");
    }
}

#[test]
fn equal_data_and_input_still_work() {
    let to = format!("0x{}", "22".repeat(20));
    // 2 nonzero bytes: tokens = 8, EIP-7623 floor 21_000 + 80 = 0x5258.
    let params = format!(r#"{{"to":"{to}","data":"0x1234","input":"0x1234"}}"#);
    let response = call("eth_estimateGas", &params);
    assert!(response.contains(r#""result":"0x5258""#), "got {response}");
    let response = call("eth_call", &params);
    assert!(response.contains(r#""result":"0x""#), "got {response}");

    // Either alias alone, and null for the other, are unchanged.
    for params in [
        format!(r#"{{"to":"{to}","input":"0x1234"}}"#),
        format!(r#"{{"to":"{to}","data":null,"input":"0x1234"}}"#),
        format!(r#"{{"to":"{to}","data":"0x1234","input":null}}"#),
    ] {
        let response = call("eth_estimateGas", &params);
        assert!(response.contains(r#""result":"0x5258""#), "got {response}");
    }
}
