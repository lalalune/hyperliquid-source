use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(8, 8, 5.0, 5.0),
    )
}

#[test]
fn eth_call_and_estimate_gas_accept_named_params() {
    let mut srv = server();
    // Named form the #115 visitor accepts (request/block_id), as hl-node parses it.
    let (_, call) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{"request":{"to":"0x2222222222222222222222222222222222222222"},"block_id":"latest"}}"#,
    );
    assert!(call.contains(r#""result":"0x""#), "got {call}");
    let (_, call_camel) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":2,"method":"eth_call","params":{"blockId":null,"request":{"to":"0x2222222222222222222222222222222222222222"},"stateOverrides":{},"blockOverrides":{}}}"#,
    );
    assert!(call_camel.contains(r#""result":"0x""#), "got {call_camel}");
    let (_, est) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":3,"method":"eth_estimateGas","params":{"request":{"to":"0x2222222222222222222222222222222222222222"},"blockId":"latest","state_override":{}}}"#,
    );
    assert!(est.contains(r#""result":"0x5208""#), "got {est}");
    // Positional form unchanged, including a null block argument.
    let (_, pos) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":4,"method":"eth_call","params":[{"to":"0x2222222222222222222222222222222222222222"},null]}"#,
    );
    assert!(pos.contains(r#""result":"0x""#), "got {pos}");
}

#[test]
fn eth_call_named_params_reject_missing_or_duplicate_request() {
    let mut srv = server();
    for req in [
        &br#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":{"block_id":"latest"}}"#[..],
        &br#"{"jsonrpc":"2.0","id":2,"method":"eth_estimateGas","params":{"request":{},"request":{}}}"#[..],
        &br#"{"jsonrpc":"2.0","id":3,"method":"eth_call","params":{"request":{},"block_id":"latest","blockId":"latest"}}"#[..],
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains("-32602"), "got {body}");
    }
}
