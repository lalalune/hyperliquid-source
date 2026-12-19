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
fn single_evm_rpc_rejects_malformed_and_non_object_json() {
    let dir = std::env::temp_dir().join(format!(
        "hl-evm-rpc-json-val-{}-{}",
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

    // Control: valid request succeeds.
    let ok = post_evm(addr, r#"{"jsonrpc":"2.0","method":"eth_chainId","id":1}"#);
    assert!(ok.starts_with("HTTP/1.1 200"), "expected 200, got: {ok}");
    assert!(ok.contains(r#""result":"#), "expected result, got: {ok}");

    // Malformed / truncated / trailing garbage JSON must return -32700 Parse error, not 200 result or 204.
    for bad in [
        r#"{"method":"eth_chainId","id":1"#,
        r#"{"method":"eth_chainId","id":1} trailing"#,
        r#"{"method":"eth_chainId", broken"#,
    ] {
        let resp = post_evm(addr, bad);
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains(r#""code":-32700"#),
            "expected -32700 Parse error for `{bad}`, got: {resp}"
        );
    }

    // Valid non-object JSON must return -32600 Invalid Request, matching batch handling.
    let non_obj = post_evm(addr, "123");
    assert!(
        non_obj.starts_with("HTTP/1.1 200") && non_obj.contains(r#""code":-32600"#),
        "expected -32600 Invalid Request for `123`, got: {non_obj}"
    );

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
