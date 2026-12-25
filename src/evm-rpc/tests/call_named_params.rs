use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(8, 8, 5.0, 5.0),
    )
}

#[test]
fn call_and_estimate_accept_named_params() {
    let mut srv = server();
    for (req, want) in [
        (
            &br#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{"request":{"to":"0x2222222222222222222222222222222222222222"},"block_id":"latest"}}"#[..],
            r#""result":"0x""#,
        ),
        (
            &br#"{"jsonrpc":"2.0","id":2,"method":"eth_call","params":{"blockId":null,"request":{"to":"0x2222222222222222222222222222222222222222"},"stateOverrides":{},"blockOverrides":{}}}"#[..],
            r#""result":"0x""#,
        ),
        (
            &br#"{"jsonrpc":"2.0","id":3,"method":"eth_estimateGas","params":{"request":{"to":"0x2222222222222222222222222222222222222222"}}}"#[..],
            r#""result":"0x5208""#,
        ),
        (
            &br#"{"jsonrpc":"2.0","id":4,"method":"eth_estimateGas","params":{"state_override":{},"request":{"to":"0x2222222222222222222222222222222222222222"},"unrelated":1}}"#[..],
            r#""result":"0x5208""#,
        ),
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains(want), "got {body}");
    }
}

#[test]
fn call_and_estimate_named_params_reject_missing_or_duplicate() {
    let mut srv = server();
    for req in [
        &br#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{"block_id":"latest"}}"#[..],
        &br#"{"jsonrpc":"2.0","id":2,"method":"eth_call","params":{"request":{"to":"0x2222222222222222222222222222222222222222"},"block_id":"latest","blockId":"latest"}}"#[..],
        &br#"{"jsonrpc":"2.0","id":3,"method":"eth_estimateGas","params":{"request":{"to":"0x2222222222222222222222222222222222222222"},"state_override":{},"stateOverride":{}}}"#[..],
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains("-32602"), "got {body}");
    }
}
