//! `/evm` transaction-index strings follow the #115 `Index` decoder: the hex
//! prefix is the two bytes `0x` (`0x26e65fe` compares `0x7830`). Uppercase
//! `0X` is not that prefix. Leading zeros after `0x` stay accepted, matching
//! the same decoder and the maintainer review of #18698.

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

fn body_of(http_resp: &str) -> &str {
    http_resp.split_once("\r\n\r\n").unwrap().1
}

#[test]
fn tx_index_rejects_uppercase_0x_prefix_and_keeps_leading_zeros() {
    let dir = std::env::temp_dir().join(format!(
        "hl-evm-rpc-tx-index-0x-{}-{}",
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
    let dummy_hash = format!("0x{}", "11".repeat(32));

    // Index decoding happens before the block read (`0x2d10750`). A missing
    // height is -32603, so a parsed index is any reply other than -32602.
    let lowercase = post_evm(
        addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x0"]}"#,
    );
    assert!(
        !body_of(&lowercase).contains("-32602"),
        "lowercase 0x0 index must still parse, got: {lowercase}"
    );

    let leading_zeros = post_evm(
        addr,
        r#"{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1","0x0000"]}"#,
    );
    assert!(
        !body_of(&leading_zeros).contains("-32602"),
        "#115 accepts leading zeros on the index, got: {leading_zeros}"
    );

    let numeric = post_evm(
        addr,
        r#"{"jsonrpc":"2.0","id":3,"method":"eth_getTransactionByBlockNumberAndIndex","params":["0x1",0]}"#,
    );
    assert!(
        !body_of(&numeric).contains("-32602"),
        "bare JSON number index must still parse, got: {numeric}"
    );

    for (id, method, params) in [
        (
            4,
            "eth_getTransactionByBlockNumberAndIndex",
            r#"["0x1","0X0"]"#.to_string(),
        ),
        (
            5,
            "eth_getTransactionByBlockNumberAndIndex",
            r#"["0x1","0X1"]"#.to_string(),
        ),
        (
            6,
            "eth_getTransactionByBlockHashAndIndex",
            format!(r#"["{dummy_hash}","0X0"]"#),
        ),
    ] {
        let req = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#);
        let resp = post_evm(addr, &req);
        assert!(
            body_of(&resp).contains(r#""code":-32602"#),
            "uppercase 0X index must be invalid params for {method} {params}, got: {resp}"
        );
    }

    // Every string of the interpreted #115 decoder (0x26e6440): it is accepted
    // there exactly when the reply here is not invalid params.
    let vectors = include_str!(
        "../../../research/work-items/RE-012-node115-tx-index-text/vectors.tsv"
    );
    let mut wrong = Vec::new();
    for line in vectors.lines() {
        let (text, expected) = line.split_once('\t').unwrap();
        for (method, block) in [
            ("eth_getTransactionByBlockNumberAndIndex", "0x1"),
            ("eth_getTransactionByBlockHashAndIndex", dummy_hash.as_str()),
        ] {
            let req = format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":["{block}",{text}]}}"#
            );
            let resp = post_evm(addr, &req);
            if body_of(&resp).contains("-32602") != (expected == "err") {
                wrong.push(format!("{method} {text}: #115 {expected}, got {}", body_of(&resp)));
            }
        }
    }
    assert_eq!(vectors.lines().count(), 432);
    assert!(wrong.is_empty(), "{} replies differ:\n{}", wrong.len(), wrong.join("\n"));

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
