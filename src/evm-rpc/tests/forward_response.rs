use evm_rpc::forwarder::{finish_forward_body, Response};

#[test]
fn poll_distinguishes_peer_errors_from_invalid_responses() {
    let body = r#"{"error":{"message":"peer","code":-32000,"data":[1]}}"#;
    assert_eq!(
        finish_forward_body(&format!("{body}\r\n")).unwrap(),
        Response::Error {
            tag: 1,
            category: 7,
            code: -32000,
            message: b"peer".to_vec(),
            data: Some(b"[1]".to_vec())
        }
    );
    for bad in ["", "[]", "{", "{}", &format!("{body}\x0b")] {
        assert_eq!(
            finish_forward_body(bad).unwrap(),
            Response::Error {
                tag: 2,
                category: 7,
                code: -32000,
                message: b"Invalid transaction response.".to_vec(),
                data: None
            }
        );
    }
}

#[test]
fn only_admitted_forwards_consume_completions() {
    use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
    use global_constants::ChainName;

    let mut server = EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Sandbox),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    );
    let request = r#"{"jsonrpc":"2.0","id":"a","method":"eth_sendRawTransaction","params":["01"]}"#;
    server
        .backend
        .queue_forward_body(r#"{"id":9,"error":[-32602,"bad",{"detail":"\""}]}"#)
        .unwrap();
    server.backend.queue_forward_body("{}").unwrap();
    let (_, unsupported) = server.handle_http_body(request.as_bytes());
    assert!(unsupported.contains("Unexpected error (code=30000)"));
    assert!(server.backend.forwarded_raw_txs.is_empty());
    server.backend.chain = ChainName::Testnet;
    let (_, invalid) = server.handle_http_body(request.replace("01", "zz").as_bytes());
    assert!(invalid.contains("-32602"));
    assert!(server.backend.forwarded_raw_txs.is_empty());
    let (_, batch) = server.handle_http_body(format!("[{request},{request},{request}]").as_bytes());
    assert_eq!(
        batch,
        concat!(
            r#"[{"jsonrpc":"2.0","id":"a","error":{"code":-32602,"message":"bad","data":{"detail":"\""}}},"#,
            r#"{"jsonrpc":"2.0","id":"a","error":{"code":-32000,"message":"Invalid transaction response."}},"#,
            r#"{"jsonrpc":"2.0","id":"a","error":{"code":-32000,"message":"Unable to send transaction."}}]"#
        )
    );
    assert_eq!(server.backend.forwarded_raw_txs, vec![vec![1]; 3]);
}
