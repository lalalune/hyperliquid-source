//! What `POST /evm` and `POST /info` answer to a body they do not read, over loopback HTTP, against
//! `RE-012-i11361-evm-request-limits`. `evm_request_tests` has the other bodies.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer};
use serde_json::Value;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-012-i11361-evm-request-limits/vectors.json"
);

/// The status, `Content-Type` and body of the reply. `length` is what the head announces.
fn post(addr: SocketAddr, path: &str, kind: Option<&str>, length: usize, body: &[u8]) -> (u64, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let kind = kind.map(|kind| format!("Content-Type: {kind}\r\n")).unwrap_or_default();
    write!(stream, "POST {path} HTTP/1.1\r\n{kind}Content-Length: {length}\r\n\r\n").unwrap();
    stream.write_all(body).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let kind = head.lines().find_map(|line| line.strip_prefix("Content-Type: ")).unwrap();
    (head[9..12].parse().unwrap(), kind.to_owned(), body.to_owned())
}

#[test]
fn a_body_that_is_not_read_has_the_reply_of_node115() {
    let dir = std::env::temp_dir().join(format!("hl-evm-request-limits-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    let server = LocalHttpServer::start(
        Arc::new(RwLock::new(engine)),
        HttpServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            serve_info: true,
            serve_evm_rpc: true,
        },
    )
    .unwrap();
    let addr = server.local_addr();
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let refused = &vectors["refused"];
    let expected = |row: &Value| {
        let text = row[1].as_str().unwrap().to_owned();
        (row[0].as_u64().unwrap(), "text/plain; charset=utf-8".to_owned(), text)
    };
    let json = Some("application/json");

    // The longest body is read, and one more byte is refused.
    let limit = refused["limit"].as_u64().unwrap() as usize;
    let mut longest = br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}"#.to_vec();
    longest.resize(limit, b' ');
    let (status, kind, body) = post(addr, "/evm", None, limit, &longest);
    assert_eq!((status, kind.as_str()), (200, "application/json"));
    assert_eq!(body, r#"{"jsonrpc":"2.0","id":1,"result":"0x3e4"}"#);
    assert_eq!(post(addr, "/evm", None, limit + 1, b""), expected(&refused["evm"][0]));
    let mut longest = br#"{"type":"exchangeStatus"}"#.to_vec();
    longest.resize(limit, b' ');
    assert_eq!(post(addr, "/info", json, limit, &longest).0, 200);
    assert_eq!(post(addr, "/info", json, limit + 1, b""), expected(&refused["info"][0]));
    // The type is checked before the body.
    assert_eq!(post(addr, "/info", None, limit + 1, b""), expected(&refused["info"][4]));

    // The same places in the text as in the vectors.
    assert_eq!(post(addr, "/evm", None, 5, b"[1,\xff]"), expected(&refused["evm"][1]));
    assert_eq!(post(addr, "/evm", None, 4, b"[1,\xc3"), expected(&refused["evm"][2]));

    // A batch over HTTP.
    let calls = vectors["texts"].as_array().unwrap();
    let is_long = |row: &&Value| row[1].as_str().unwrap().contains("-32010");
    let row = calls.iter().find(is_long).unwrap();
    let text = row[0].as_str().unwrap();
    let (status, kind, body) = post(addr, "/evm", json, text.len(), text.as_bytes());
    assert_eq!((status, kind.as_str(), body.as_str()), (200, "application/json", row[1].as_str().unwrap()));

    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
