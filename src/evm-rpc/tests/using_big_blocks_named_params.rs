use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    let mut backend = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
    backend.big_block_users.insert([0x11; 20]);
    EvmRpcServer::new(backend, ExpensiveCallLimiter::new(8, 8, 5.0, 5.0))
}

#[test]
fn using_big_blocks_accepts_named_address() {
    let mut srv = server();
    // Named form like the other single-argument reads (e.g. eth_getLogs
    // {"filter": ...}, account reads {"address": ...}); positional control.
    for req in [
        &br#"{"jsonrpc":"2.0","id":1,"method":"eth_usingBigBlocks","params":{"address":"0x1111111111111111111111111111111111111111"}}"#[..],
        &br#"{"jsonrpc":"2.0","id":2,"method":"eth_usingBigBlocks","params":["0x1111111111111111111111111111111111111111"]}"#[..],
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains(r#""result":true"#), "got {body}");
    }
    let (_, body) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","id":3,"method":"eth_usingBigBlocks","params":{"address":"0x2222222222222222222222222222222222222222"}}"#,
    );
    assert!(body.contains(r#""result":false"#), "got {body}");
}

#[test]
fn using_big_blocks_named_params_reject_missing_or_duplicate() {
    let mut srv = server();
    for req in [
        &br#"{"jsonrpc":"2.0","id":1,"method":"eth_usingBigBlocks","params":{}}"#[..],
        &br#"{"jsonrpc":"2.0","id":2,"method":"eth_usingBigBlocks","params":{"address":"0x1111111111111111111111111111111111111111","address":"0x1111111111111111111111111111111111111111"}}"#[..],
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains("-32602"), "got {body}");
    }
}
