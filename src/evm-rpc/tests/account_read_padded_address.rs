use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Mainnet),
        ExpensiveCallLimiter::new(8, 8, 5.0, 5.0),
    )
}

#[test]
fn account_reads_accept_zero_padded_address() {
    let mut srv = server();
    // 32-byte ABI-padded form of 0x2222...2222, as hl-node's
    // parse_address20 (#115 alloy Address reader) accepts.
    let padded = format!("0x{}2222222222222222222222222222222222222222", "0".repeat(24));
    for method in ["eth_getBalance", "eth_getTransactionCount", "eth_getCode"] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["{padded}","latest"]}}"#
        );
        let (_, body) = srv.handle_http_body(req.as_bytes());
        assert!(body.contains("\"result\""), "{method} got {body}");
    }
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getStorageAt","params":["{padded}","0x0","latest"]}}"#
    );
    let (_, body) = srv.handle_http_body(req.as_bytes());
    assert!(body.contains("\"result\""), "eth_getStorageAt got {body}");
}

#[test]
fn account_reads_reject_nonzero_address_padding() {
    let mut srv = server();
    // A non-zero leading digit means the value does not fit an address.
    let req = br#"{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["0x0000000000000000000000012222222222222222222222222222222222222222","latest"]}"#;
    let (_, body) = srv.handle_http_body(req);
    assert!(body.contains("-32602"), "got {body}");
}

#[test]
fn account_reads_reject_non_ascii_address_without_panicking() {
    let mut srv = server();
    // 'é' is two bytes; with 39 ASCII digits the byte length is 41, so the
    // padding prefix_len (1) falls inside the multibyte character. This must
    // be -32602, not a non-char-boundary panic.
    let addr = format!("0x\u{e9}{}", "2".repeat(39));
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_getBalance","params":["{addr}","latest"]}}"#
    );
    let (_, body) = srv.handle_http_body(req.as_bytes());
    assert!(body.contains("-32602"), "got {body}");
}
