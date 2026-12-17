//! The local API has to stay responsive while other clients are slow, and it
//! must not act on a request it did not receive in full.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::http_server::{
    HttpServerConfig, LocalHttpServer, MAX_CONNECTIONS, MAX_HTTP_BODY_BYTES, http_get, http_post,
};

struct Node {
    dir: PathBuf,
    engine: Arc<RwLock<NodeEngine>>,
    server: Option<LocalHttpServer>,
}

impl Node {
    fn start(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-http-{label}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let engine = NodeEngine::open_or_restore(ChainName::Local, &dir).unwrap();
        let engine = Arc::new(RwLock::new(engine));
        let server = LocalHttpServer::start(
            Arc::clone(&engine),
            HttpServerConfig {
                bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                serve_info: true,
                serve_evm_rpc: true,
            },
        )
        .unwrap();
        Self { dir, engine, server: Some(server) }
    }

    fn addr(&self) -> SocketAddr {
        self.server.as_ref().unwrap().local_addr()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.server.take();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn raw_status(addr: SocketAddr, request: &[u8], half_close: bool) -> Option<u16> {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.write_all(request).unwrap();
    if half_close {
        stream.shutdown(Shutdown::Write).unwrap();
    }
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).split_whitespace().nth(1)?.parse().ok()
}

#[test]
fn idle_connections_do_not_delay_health() {
    let node = Node::start("idle");
    let idle: Vec<_> = (0..8).map(|_| TcpStream::connect(node.addr()).unwrap()).collect();
    thread::sleep(Duration::from_millis(50));
    let start = Instant::now();
    assert_eq!(http_get(node.addr(), "/health").unwrap().status_code, 200);
    assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    drop(idle);
}

#[test]
fn connections_beyond_the_cap_are_refused_and_capacity_returns() {
    let node = Node::start("cap");
    let idle: Vec<_> =
        (0..MAX_CONNECTIONS).map(|_| TcpStream::connect(node.addr()).unwrap()).collect();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(raw_status(node.addr(), b"", false), Some(503));
    drop(idle);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(http_get(node.addr(), "/health").unwrap().status_code, 200);
}

#[test]
fn incomplete_and_oversized_requests_never_reach_a_handler() {
    let node = Node::start("framing");
    let body = r#"{"type":"exchangeStatus"}"#;
    let request = |length: &str| {
        format!(
            "POST /info HTTP/1.1\r\nContent-Type: application/json\r\n\
             Content-Length: {length}\r\n\r\n{body}"
        )
        .into_bytes()
    };
    let exact = body.len().to_string();
    assert_eq!(raw_status(node.addr(), &request(&exact), false), Some(200));
    // Valid JSON arrives, but the sender promised one more byte.
    let short = (body.len() + 1).to_string();
    assert_eq!(raw_status(node.addr(), &request(&short), true), Some(400));
    for bad in ["-1", "+25", "25,25", "", "x"] {
        assert_eq!(raw_status(node.addr(), &request(bad), false), Some(400), "{bad:?}");
    }
    let twice = format!(
        "POST /info HTTP/1.1\r\nContent-Length: {exact}\r\nContent-Length: 1\r\n\r\n{body}"
    );
    assert_eq!(raw_status(node.addr(), twice.as_bytes(), false), Some(400));
    let over = (MAX_HTTP_BODY_BYTES + 1).to_string();
    assert_eq!(raw_status(node.addr(), &request(&over), false), Some(413));
}

#[test]
fn concurrent_readers_see_one_coherent_block_at_a_time() {
    let node = Node::start("coherent");
    let addr = node.addr();
    let readers: Vec<_> = (0..8)
        .map(|_| {
            thread::spawn(move || {
                (0..25)
                    .map(|_| {
                        let reply =
                            http_post(addr, "/info", r#"{"type":"exchangeStatus"}"#).unwrap();
                        assert_eq!(reply.status_code, 200);
                        let json: serde_json::Value = serde_json::from_str(&reply.body).unwrap();
                        let root = json["abciStateRoot"].as_str().unwrap().to_owned();
                        (json["height"].as_u64().unwrap(), json["round"].as_u64().unwrap(), root)
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut roots = vec![node.engine.read().unwrap().abci_state_root_hex()];
    for height in 1..=40 {
        let block = NodeBlock {
            height,
            round: height * 3,
            proposer_id: 0,
            tx_payload: vec![height as u8],
            evm_kvs_writes: vec![(vec![height as u8], vec![1])],
        };
        let mut engine = node.engine.write().unwrap();
        engine.apply_block(block).unwrap();
        roots.push(engine.abci_state_root_hex());
        drop(engine);
        thread::sleep(Duration::from_millis(1));
    }
    for reader in readers {
        let seen = reader.join().unwrap();
        assert!(seen.windows(2).all(|pair| pair[0].0 <= pair[1].0), "height went backwards");
        for (height, round, root) in seen {
            assert_eq!(round, height * 3);
            assert_eq!(root, roots[height as usize]);
        }
    }
}
