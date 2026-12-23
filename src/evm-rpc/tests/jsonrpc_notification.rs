use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    )
}

#[test]
fn notifications_are_executed_without_a_reply() {
    let mut srv = server();

    let (status, body) = srv.handle_http_body(
        br#"{"jsonrpc":"2.0","method":"eth_blockNumber","params":[]}"#,
    );
    assert_eq!((status, body.as_str()), (200, ""));

    // A batch containing only notifications also has no reply body.
    let (status, body) = srv.handle_http_body(
        br#"[{"jsonrpc":"2.0","method":"eth_blockNumber"},{"jsonrpc":"2.0","method":"eth_chainId"}]"#,
    );
    assert_eq!((status, body.as_str()), (200, ""));

    // In a mixed batch, only the identified request is answered.
    let (status, body) = srv.handle_http_body(
        br#"[{"jsonrpc":"2.0","method":"eth_blockNumber"},{"jsonrpc":"2.0","id":7,"method":"eth_chainId"}]"#,
    );
    assert_eq!(status, 200);
    assert_eq!(body.matches(r#""id":"#).count(), 1);
    assert!(body.contains(r#""id":7"#), "unexpected response: {body}");

    // An invalid request object is not a notification and still gets an error.
    let (status, body) = srv.handle_http_body(br#"{"jsonrpc":"2.0","params":[]}"#);
    assert_eq!(status, 200);
    assert!(body.contains(r#""code":-32600"#), "unexpected response: {body}");

    // An empty batch is not an all-notification batch: JSON-RPC 2.0
    // requires a single Invalid Request error response.
    let (status, body) = srv.handle_http_body(b"[]");
    assert_eq!(status, 200);
    assert!(body.contains(r#""code":-32600"#), "unexpected response: {body}");
    assert_eq!(body.matches(r#""code":"#).count(), 1);
}
