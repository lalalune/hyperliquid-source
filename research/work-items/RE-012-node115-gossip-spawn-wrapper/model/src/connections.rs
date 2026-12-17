// Clean-room model (MIT) of the node/src/connections.rs:571 tokio::spawn wrapper at node #115 0x5a64350.
// Field types and the async body are stand-ins that reproduce the future layout only.
use std::sync::Arc;
use std::hint::black_box;

pub struct Peers { pub a: Vec<String>, pub b: Vec<String>, pub c: Vec<String>, pub d: Vec<String>, pub e: Vec<String>, pub f: Vec<String>, pub n: u64 }
pub struct Conf { pub a: Vec<String>, pub b: Vec<String>, pub c: Vec<String>, pub d: Vec<String>, pub e: Vec<String>, pub f: Vec<String>, pub n: u64, pub m: u64 }

pub struct Peer(pub u64);

pub struct Inner([u64; 91]);

pub async fn exchange(port: u32) {
    let names: Vec<String> = black_box(Vec::new());
    let x = Inner([black_box(port as u64); 91]);
    tokio::task::yield_now().await;
    black_box((&x, &names));
}

pub async fn step(p: &Peers, c: &Conf, a: &Peer, port: u32) {
    let buf: Vec<u8> = Vec::with_capacity(black_box(64));
    exchange(port).await;
    black_box((&buf, p.n, c.n, a.0));
}

pub fn spawn_gossip(p: Peers, c: Conf, port: u32, a: Arc<Peer>) {
    tokio::spawn(async move {
        loop {
            step(&p, &c, &a, port).await;
        }
    });
}
