use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(8, 8, 5.0, 5.0),
    )
}

#[test]
fn eth_call_accepts_well_formed_state_and_block_overrides() {
    let mut srv = server();
    let (_, body) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x2222222222222222222222222222222222222222"},"latest",{"0x1111111111111111111111111111111111111111":{"balance":"0xde0b6b3a7640000","nonce":"0x1","code":"0x6000","stateDiff":{"0x0000000000000000000000000000000000000000000000000000000000000000":"0x0000000000000000000000000000000000000000000000000000000000000001"}}},{"number":"0x10","timestamp":"0x65f00000","coinbase":"0x3333333333333333333333333333333333333333","blockHash":{"123":"0x0000000000000000000000000000000000000000000000000000000000000000"}}]}"#,
    );
    assert!(body.contains(r#""result":"0x""#), "got {body}");
    let (_, est) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":2,"method":"eth_estimateGas","params":[{"to":"0x2222222222222222222222222222222222222222"},"latest",null]}"#,
    );
    assert!(est.contains(r#""result":"0x5208""#), "got {est}");
}

#[test]
fn eth_call_rejects_malformed_overrides_and_extra_params() {
    let mut srv = server();
    for req in [
        // `state` and `stateDiff` together: #115 refuses when applying.
        &br#"{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{},"latest",{"0x1111111111111111111111111111111111111111":{"state":{},"stateDiff":{}}}]}"#[..],
        // Override key is not a 20-byte address.
        &br#"{"jsonrpc":"2.0","id":2,"method":"eth_call","params":[{},"latest",{"0x1234":{"balance":"0x1"}}]}"#[..],
        // Unknown account-override field.
        &br#"{"jsonrpc":"2.0","id":3,"method":"eth_estimateGas","params":[{},"latest",{"0x1111111111111111111111111111111111111111":{"bogus":"0x1"}}]}"#[..],
        // Block override coinbase is not a 20-byte address.
        &br#"{"jsonrpc":"2.0","id":4,"method":"eth_call","params":[{},"latest",{},{"coinbase":"0x1234"}]}"#[..],
        // Repeated block-override field via its alias.
        &br#"{"jsonrpc":"2.0","id":5,"method":"eth_call","params":[{},"latest",{},{"number":"0x1","blockNumber":"0x2"}]}"#[..],
        // Fifth positional argument.
        &br#"{"jsonrpc":"2.0","id":6,"method":"eth_call","params":[{},"latest",{},{},"extra"]}"#[..],
        // eth_estimateGas has no block-overrides argument.
        &br#"{"jsonrpc":"2.0","id":7,"method":"eth_estimateGas","params":[{},"latest",{},{}]}"#[..],
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains("-32602"), "got {body}");
    }
}
