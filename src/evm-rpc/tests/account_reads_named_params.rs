use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(8, 8, 5.0, 5.0),
    )
}

#[test]
fn account_reads_accept_named_params() {
    let mut srv = server();
    // Named form like the eth_getStorageAt visitor: address + blockId/block_id.
    for (req, want) in [
        (
            &br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":{"address":"0x2222222222222222222222222222222222222222","block_id":"latest"}}"#[..],
            r#""result":"0x0""#,
        ),
        (
            &br#"{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionCount","params":{"blockId":null,"address":"0x2222222222222222222222222222222222222222"}}"#[..],
            r#""result":"0x0""#,
        ),
        (
            &br#"{"jsonrpc":"2.0","id":3,"method":"eth_getCode","params":{"address":"0x2222222222222222222222222222222222222222","blockId":"latest"}}"#[..],
            r#""result":"0x""#,
        ),
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains(want), "got {body}");
    }
}

#[test]
fn account_reads_named_params_reject_missing_or_duplicate() {
    let mut srv = server();
    for req in [
        &br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":{"block_id":"latest"}}"#[..],
        &br#"{"jsonrpc":"2.0","id":2,"method":"eth_getCode","params":{"address":"0x2222222222222222222222222222222222222222","block_id":"latest","blockId":"latest"}}"#[..],
    ] {
        let (_, body) = srv.handle_http_body(req);
        assert!(body.contains("-32602"), "got {body}");
    }
}
