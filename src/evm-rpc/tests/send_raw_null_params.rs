use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

#[test]
fn null_params_matches_missing_params_for_send_raw_transaction() {
    let mut rpc = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Testnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let expected = concat!(
        r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"#,
        r#""message":"Invalid params","data":"No more params"}}"#
    );
    for request in [
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_sendRawTransaction"}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_sendRawTransaction","params":[]}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"eth_sendRawTransaction","params":null}"#,
    ] {
        assert_eq!(rpc.handle_http_body(request.as_bytes()).1, expected, "{request}");
    }
    assert!(rpc.backend.forwarded_raw_txs.is_empty());
}
