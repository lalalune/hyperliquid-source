use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};
use global_constants::ChainName;

fn server() -> EvmRpcServer {
    EvmRpcServer::new(
        InMemoryEvmRpcBackend::new(ChainName::Testnet),
        ExpensiveCallLimiter::new(2, 2, 5.0, 5.0),
    )
}

fn send(server: &mut EvmRpcServer, params: &str) -> String {
    let request = format!(r#"{{"id":7,"method":"eth_sendRawTransaction","params":{params}}}"#);
    server.handle_http_body(request.as_bytes()).1
}

#[test]
fn named_and_positional_values_share_the_forward_poll() {
    let mut rpc = server();
    rpc.backend
        .queue_forward_body(r#"{"error":[-32000,"peer"]}"#)
        .unwrap();
    for bad in [
        "[]",
        "{}",
        r#"{"bytes":[],"byt\u0065s":"ff"}"#,
        r#"{"bytes":"0X00"}"#,
        r#"{"other":[]}"#,
        "[[1,-0]]",
        "[[1.0]]",
        "[[1e0]]",
        "[[256]]",
        r#"[["1"]]"#,
    ] {
        assert!(send(&mut rpc, bad).contains("-32602"), "{bad}");
    }
    assert!(rpc.backend.forwarded_raw_txs.is_empty());
    assert!(send(&mut rpc, r#"{"ignore":{},"bytes":[0,255]}"#).contains("peer"));
    for good in [
        r#"["00fF"]"#,
        "[[0,255],42]",
        r#"{"bytes":"0x"}"#,
        r#"[""]"#,
        "[[]]",
    ] {
        assert!(send(&mut rpc, good).contains("Unable to send"), "{good}");
    }
    assert_eq!(
        rpc.backend.forwarded_raw_txs,
        [
            vec![0, 255],
            vec![0, 255],
            vec![0, 255],
            vec![],
            vec![],
            vec![]
        ]
    );
}
