use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, RwLock};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};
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
fn earliest_tag_resolves_to_block_zero_not_chain_tip() {
    let dir = std::env::temp_dir().join(format!(
        "hl-evm-rpc-earliest-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();

    let mut eng = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
    eng.apply_block(NodeBlock {
        height: 1,
        round: 2,
        proposer_id: 1,
        tx_payload: Vec::new(),
        evm_kvs_writes: Vec::new(),
    })
    .unwrap();
    assert_eq!(eng.latest_height(), 1);

    let server = LocalHttpServer::start(
        Arc::new(RwLock::new(eng)),
        HttpServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            serve_info: false,
            serve_evm_rpc: true,
        },
    )
    .unwrap();
    let addr = server.local_addr();

    // eth_getBlockByNumber("earliest") must return genesis block 0x0, identical to "0x0".
    let earliest_blk = post_evm(
        addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["earliest",false]}"#,
    );
    let zero_blk = post_evm(
        addr,
        r#"{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x0",false]}"#,
    );
    assert!(
        body_of(&earliest_blk).contains(r#""number":"0x0""#),
        "expected genesis block 0x0 for earliest, got: {earliest_blk}"
    );
    assert_eq!(body_of(&earliest_blk), body_of(&zero_blk));

    // Historical state queries at "earliest" when tip is height 1 must return Unavailable (-32000),
    // matching "0x0" instead of silently returning tip state.
    let earliest_nonce = post_evm(
        addr,
        r#"{"jsonrpc":"2.0","id":2,"method":"eth_getTransactionCount","params":["0x0000000000000000000000000000000000000001","earliest"]}"#,
    );
    assert!(
        body_of(&earliest_nonce).contains(r#""code":-32000"#),
        "expected -32000 Unavailable for historical earliest nonce, got: {earliest_nonce}"
    );

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
