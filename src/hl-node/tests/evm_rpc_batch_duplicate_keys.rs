use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer};

fn post_evm(addr: SocketAddr, body: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    let req = format!(
        "POST /evm HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    resp
}

#[test]
fn batch_evm_rpc_preserves_raw_object_bytes_and_rejects_duplicate_bytes_param() {
    let dir = std::env::temp_dir().join(format!(
        "hl-evm-rpc-batch-dup-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let engine = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap(),
    ));
    let server = LocalHttpServer::start(
        engine,
        HttpServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            serve_info: false,
            serve_evm_rpc: true,
        },
    )
    .unwrap();
    let addr = server.local_addr();

    let dup_req = r#"{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":{"bytes":"0x00","bytes":"0x01"}}"#;

    // Single request rejects duplicate `bytes` with -32602 Invalid params.
    let single = post_evm(addr, dup_req);
    assert!(
        single.starts_with("HTTP/1.1 200") && single.contains(r#""code":-32602"#),
        "expected -32602 for single duplicate bytes, got: {single}"
    );

    // Identical request inside a JSON-RPC batch must ALSO return -32602 Invalid params
    // rather than silently dropping the first `bytes` key via serde_json::Value.
    let batch = post_evm(addr, &format!("[{dup_req}]"));
    assert!(
        batch.starts_with("HTTP/1.1 200") && batch.contains(r#""code":-32602"#),
        "expected -32602 for batch duplicate bytes, got: {batch}"
    );

    // Mixed batch with non-object, string containing delimiters, valid call, and duplicate-key call.
    let mixed = post_evm(
        addr,
        &format!(
            r#"[123, {{"jsonrpc":"2.0","id":"a, ]","method":"eth_chainId"}}, {dup_req}]"#
        ),
    );
    let body = mixed.split_once("\r\n\r\n").unwrap().1;
    assert!(body.contains(r#""code":-32600"#), "got: {body}");
    assert!(body.contains(r#""id":"a, ]","result":"0x3e4""#), "got: {body}");
    assert!(body.contains(r#""id":1,"error":{"code":-32602"#), "got: {body}");

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
