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

#[test]
fn missing_data_tracks_only_the_outer_request_in_a_batch() {
    let mut rpc = server();
    rpc.backend
        .queue_forward_body(r#"{"error":[-32000,"peer"]}"#)
        .unwrap();
    let (_, out) = rpc.handle_http_body(
        br#"[
        0,
        {"id":1,"method":"eth_sendRawTransaction","params":[ ]},
        {"id":2,"method":"eth_sendRawTransaction","params":[]},
        {"id":3,"method":"eth_sendRawTransaction"},
        {"id":4,"method":"eth_sendRawTransaction","params":{"params":[],"bytes":[]}}
    ]"#,
    );
    assert_eq!(out.matches("No more params").count(), 2);
    for id in [2, 3] {
        assert!(out.contains(&format!(r#""id":{id},"error":{{"code":-32602,"message":"Invalid params","data":"No more params"}}"#)));
    }
    assert!(out.contains(r#""id":4,"error":{"code":-32000,"message":"peer"}"#));
    assert_eq!(rpc.backend.forwarded_raw_txs, [Vec::<u8>::new()]);
}

#[test]
fn named_missing_position_is_relative_to_params_and_includes_brace() {
    let mut rpc = server();
    for (params, line, column) in [
        ("   {} ", 1, 2),
        ("{\r\n\"é\":0}", 2, 7),
        ("{\"params\":{\"bytes\":[]},\"extra\":1\n\t}", 2, 2),
    ] {
        let expected = format!("missing field `bytes` at line {line} column {column}");
        assert!(send(&mut rpc, params).contains(&expected));
    }
    assert!(rpc.backend.forwarded_raw_txs.is_empty());
}

#[test]
fn duplicate_position_stops_before_colon_only_after_a_valid_first_value() {
    let mut rpc = server();
    rpc.backend
        .queue_forward_body(r#"{"error":[-32000,"peer"]}"#)
        .unwrap();
    let bad_first = send(&mut rpc, r#"{"bytes":[256],"bytes":[]}"#);
    assert!(bad_first.contains("-32602"));
    assert!(!bad_first.contains("duplicate field"));
    let (_, batch) = rpc.handle_http_body(br#"[
        {"id":1,"method":"eth_sendRawTransaction","params":{"bytes":[],"byt\u0065s"
  :null,"bytes":1}},
        {"id":2,"method":"eth_sendRawTransaction","params":{"other":{"bytes":0,"bytes":1},"bytes":[7]}}
    ]"#);
    assert!(batch.contains("duplicate field `bytes` at line 2 column 2"));
    assert!(batch.contains(r#""id":2,"error":{"code":-32000,"message":"peer"}"#));
    assert_eq!(rpc.backend.forwarded_raw_txs, [vec![7]]);
}
