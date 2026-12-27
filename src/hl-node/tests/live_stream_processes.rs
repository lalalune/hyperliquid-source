#![cfg(target_os = "linux")]
//! An `hl-node` process follows one peer on a live stream, and passes it on.
//!
//! The peer is this test. The bytes on 4001 are compared with `wire.tsv` of
//! `RE-012-i11360-live-stream-dialer`, whose `verify.py` runs the #115 readers
//! and writers over the same rows. `HL_WIRE_OUT` writes them to a file instead.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::Path;
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use bincode_fork::{encode_to_vec, standard};
use hl_node::engine::NodeEngine;
use hl_node::loopback_sync::ClientBlocksServer;
use net_utils::gossip::BroadcastGroup::{Default as Whole, SplitClientBlocks as Split};
use net_utils::{FramedTcpStream, GossipRpcRequest, GossipRpcResponse, PeerEntry};
use node_runtime::gossip_rpc::wire::ReplayPayload;
use node115_client_block_success::{Client, QuorumCertificate};
use node115_replay_wire_encoder::{encode_replay_block, encode_replay_payload};

mod node_processes;
use node_processes::qc_cluster::TestCluster;
use node_processes::{
    Dir, Node, Wire, answer_dial_back, cluster, dial, exchange, extend, frame, genesis, greeting,
    ip, proxy, read_frame,
};

const WIRE: &str =
    include_str!("../../../research/work-items/RE-012-i11360-live-stream-dialer/wire.tsv");

/// Accept streams on 4001 of `node`. Gives the time and the open connection.
fn accept(node: u8) -> Receiver<(Instant, TcpStream)> {
    let listener = TcpListener::bind((ip(node), 4001)).unwrap();
    let (send, streams) = channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let limit = Some(Duration::from_secs(30));
            stream.set_read_timeout(limit).unwrap();
            if send.send((Instant::now(), stream)).is_err() {
                return;
            }
        }
    });
    streams
}

fn next(streams: &Receiver<(Instant, TcpStream)>) -> (Instant, TcpStream) {
    streams.recv_timeout(Duration::from_secs(30)).unwrap()
}

fn whole(client: &Client) -> Vec<u8> {
    let Client { block, attachments } = client.clone();
    let payload = ReplayPayload::Block {
        block: Box::new(block),
        attachments: Some(attachments),
    };
    encode_replay_payload(&payload).unwrap()
}

fn bare(client: &Client) -> Vec<u8> {
    encode_replay_block(&client.block, None).unwrap()
}

fn transaction(bytes: &[u8]) -> Vec<u8> {
    encode_replay_payload(&ReplayPayload::Tx(bytes.to_vec())).unwrap()
}

/// The peer's own chain. Its blocks and state are on 4002 and 3999.
struct Chain {
    cluster: TestCluster,
    engine: Arc<RwLock<NodeEngine>>,
    last: QuorumCertificate,
}

impl Chain {
    fn grow(&mut self, blocks: &[&[&str]]) -> (String, Vec<Client>) {
        let blocks = blocks
            .iter()
            .map(|block| block.iter().map(|tx| tx.as_bytes().to_vec()).collect())
            .collect();
        let (clients, last) = self
            .cluster
            .build_qc_chain(self.last.clone(), blocks, &[0, 1, 2, 3]);
        self.last = last;
        let mut engine = self.engine.write().unwrap();
        engine
            .apply_verified_clients(clients.clone(), &self.cluster.execution())
            .unwrap();
        (engine.abci_state_root_hex(), clients)
    }
}

fn configure(dir: &Dir, root: u8, split: bool) {
    let text = format!(
        r#"{{"root_node_ips":[{{"Ip":"{}"}}],"try_new_peers":false,"chain":"Testnet","reserved_peer_ips":[],"split_client_blocks":{split}}}"#,
        ip(root)
    );
    let path = dir.0.join("override_gossip_config.json");
    let modified = |path: &Path| std::fs::metadata(path).and_then(|file| file.modified());
    let before = modified(&path);
    std::fs::write(&path, text).unwrap();
    // #115 reads the time of the file in whole seconds and wants a later one
    // (`0x15027d0`, `0x57d3009`). It never sees a second change in the same second.
    if let Ok(before) = before {
        let later = before + Duration::from_secs(1);
        let file = std::fs::File::options().append(true).open(&path).unwrap();
        file.set_modified(later.max(modified(&path).unwrap())).unwrap();
    }
}

#[test]
fn a_split_stream_brings_transactions_first_and_is_passed_on() {
    let cluster = cluster();
    let (producer, node) = (genesis("producer", &cluster), genesis("middle", &cluster));
    let last = cluster.genesis_qc();
    let engine = Arc::new(RwLock::new(producer.open()));
    let mut chain = Chain {
        cluster,
        engine: Arc::clone(&engine),
        last,
    };
    let (root, _) = chain.grow(&[&["one"], &[]]);
    let port = |port| SocketAddrV4::new(ip(1), port);
    let _server = ClientBlocksServer::bind(port(4002), port(3999), &engine).unwrap();
    // The node reads the server through a proxy that keeps the requests.
    let kept = proxy(2, 1, |_| {});
    let streams = accept(2);
    // This peer accepts connections and never answers.
    let _silent: Vec<_> = [4001, 4002, 3999]
        .map(|port| TcpListener::bind((ip(4), port)).unwrap())
        .into();
    configure(&node, 2, true);
    let running = Node::start(&node, Some(3), &[4, 2]);
    let mut wire = Wire::default();

    let (_, mut up) = next(&streams);
    assert_eq!(up.peer_addr().unwrap().ip(), IpAddr::V4(ip(3)));
    let hello = read_frame(&mut up);
    assert_eq!(hello, frame(&greeting(false, Split)));
    wire.row("live/greeting", 4001, "dialer", &hello);
    up.write_all(&frame(&[3])).unwrap();
    wire.row("live/greeting", 4001, "listener", &frame(&[3]));
    // Nothing comes on the stream yet. The node asks this one peer for the
    // blocks that it had before.
    running.wait_for(&format!(
        "synced to height=2 abci_root={root} from {}",
        ip(2)
    ));

    let subscribe = |node, group| {
        answer_dial_back(node);
        let mut stream = dial(Some(node), 3, 4001);
        let reply = exchange(&mut stream, &greeting(false, group));
        assert_eq!(reply, Some(frame(&[3])));
        stream
    };
    let (mut default, mut split) = (subscribe(5, Whole), subscribe(6, Split));

    // The first of two blocks has no commit proof, so it waits for the second.
    let (root, clients) = chain.grow(&[&["two", "three"], &["four"]]);
    let started = Instant::now();
    let mut up = FramedTcpStream::new(up, 1 << 20, 1 << 20).unwrap();
    let mut late = None;
    for (index, tx) in ["two", "three", "two", "four"].iter().enumerate() {
        let message = transaction(tx.as_bytes());
        up.send_bytes(&message, None, None).unwrap();
        // The second "two" is not passed on.
        if index != 2 {
            let received = read_frame(&mut split);
            assert_eq!(received, frame(&message));
            wire.row(
                &format!("live/stream-split-tx-{tx}"),
                4001,
                "listener",
                &received,
            );
        }
    }
    assert!(late.replace(subscribe(7, Split)).is_none());
    for client in &clients {
        up.send_bytes(&bare(client), None, None).unwrap();
    }
    // Only the peer that was sent all transactions gets a block without them.
    for (name, stream) in [
        ("default", &mut default),
        ("split", &mut split),
        ("late", late.as_mut().unwrap()),
    ] {
        for (index, client) in clients.iter().enumerate() {
            let received = read_frame(stream);
            wire.row(
                &format!("live/stream-{name}-{}", index + 3),
                4001,
                "listener",
                &received,
            );
            let mut one = FramedReader::of(&received);
            let expected = if name == "split" {
                bare(client)
            } else {
                whole(client)
            };
            assert_eq!(one.body(), expected, "{name}");
        }
    }
    running.wait_for(&format!(
        "synced to height=4 abci_root={root} from {}",
        ip(2)
    ));
    // The silent peer would hold up a node that asks all of them.
    let passed = started.elapsed();
    assert!(passed < Duration::from_secs(4), "{passed:?}");

    // A gap is filled from 4002 of the same peer, before the block after it.
    chain.grow(&[&["five"], &[]]);
    let (root, clients) = chain.grow(&[&["seven"]]);
    kept.lock().unwrap().clear();
    up.send_bytes(&whole(&clients[0]), None, None).unwrap();
    running.wait_for(&format!("synced to height=7 abci_root={root}"));
    let request = GossipRpcRequest::ClientBlocks {
        start_height: 5,
        end_height: 6,
    };
    let request = frame(&encode_to_vec(request, standard()).unwrap());
    let from_node: Vec<_> = kept
        .lock()
        .unwrap()
        .iter()
        .filter(|(from, ..)| *from == IpAddr::V4(ip(3)))
        .map(|(_, request, _)| request.clone())
        .collect();
    assert_eq!(from_node, [request]);
    for stream in [&mut default, &mut split] {
        for _ in 5..=7 {
            read_frame(stream);
        }
    }

    // A block that was changed ends the stream, and the next one is opened
    // after 100 ms. The settings are read again for it.
    configure(&node, 2, false);
    thread::sleep(Duration::from_secs(6));
    let (_, mut clients) = chain.grow(&[&["eight"]]);
    let good = whole(&clients[0]);
    *clients[0].attachments[0].bytes.last_mut().unwrap() ^= 1;
    let sent = Instant::now();
    up.send_bytes(&whole(&clients[0]), None, None).unwrap();
    let (again, mut up) = next(&streams);
    let delay = again - sent;
    assert!((100..2000).contains(&delay.as_millis()), "{delay:?}");
    assert_eq!(read_frame(&mut up), frame(&greeting(false, Whole)));
    up.write_all(&frame(&[3])).unwrap();
    running.wait_for("synced to height=8");
    let received = read_frame(&mut default);
    assert_eq!(FramedReader::of(&received).body(), good);
    wire.check(WIRE, "live");
}

/// One frame, which may be compressed.
struct FramedReader(Vec<u8>);

impl FramedReader {
    fn of(frame: &[u8]) -> Self {
        Self(frame.to_vec())
    }

    fn body(&mut self) -> Vec<u8> {
        net_utils::tcp::read_frame(&mut self.0.as_slice(), 1 << 20, 1 << 20)
            .unwrap()
            .0
    }
}

/// 4002 of a peer that only lists others. It closes on any other request.
fn list_peers(node: u8, rows: Vec<PeerEntry>) -> Receiver<Instant> {
    let listener = TcpListener::bind((ip(node), 4002)).unwrap();
    let (send, asked) = channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = FramedTcpStream::new(stream.unwrap(), 1000, 1000).unwrap();
            if stream.recv_limited_bincode(1000).ok() == Some(GossipRpcRequest::Peers) {
                let _ = send.send(Instant::now());
                let _ = stream.send_bincode(GossipRpcResponse::Peers(rows.clone()));
            }
        }
    });
    asked
}

#[test]
fn a_failed_peer_is_dialed_again_and_then_another_one() {
    let cluster = cluster();
    let node = genesis("choice", &cluster);
    let (first, listed, unlisted) = (accept(11), accept(12), accept(13));
    let row = |node, is_validator| PeerEntry {
        ip: ip(node),
        is_validator,
        value: 1,
    };
    let asked = list_peers(11, vec![row(12, true), row(13, false)]);
    // INFERRED #115 RE-012-peer-ingress. An empty reply completes
    // discovery immediately, leaving only the five-second queue delay.
    let empty = list_peers(12, vec![]);
    let _running = Node::start(&node, Some(14), &[11]);

    // Closed without a reply: three dials two seconds apart, and the end of the
    // attempt after five.
    let near = |from: Instant, to: Instant, seconds: f64| {
        let passed = (to - from).as_secs_f64();
        assert!(
            (seconds - 0.05..seconds + 1.0).contains(&passed),
            "{passed} for {seconds}"
        );
    };
    let (start, stream) = next(&first);
    drop(stream);
    for seconds in [2.0, 4.0] {
        let (at, stream) = next(&first);
        near(start, at, seconds);
        drop(stream);
    }
    let end = asked.recv_timeout(Duration::from_secs(30)).unwrap();
    near(start, end, 5.0);
    // Then the peers of that peer, and five seconds later the listed validator.
    let (at, mut stream) = next(&listed);
    near(end, at, 5.0);
    assert_eq!(read_frame(&mut stream), frame(&greeting(false, Whole)));
    // The refused stream is final. Peers returns no more candidates.
    stream.write_all(&frame(&[4])).unwrap();
    let answered = empty.recv_timeout(Duration::from_secs(10)).unwrap();
    let (again, mut stream) = next(&first);
    near(at, again, 5.0);
    near(answered, again, 5.0);
    println!("empty Peers to next root: {:?}", again.duration_since(answered));
    assert_eq!(read_frame(&mut stream), frame(&greeting(false, Whole)));
    stream.write_all(&frame(&[3])).unwrap();
    // No message comes, so the stream ends after twenty seconds.
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    let ended = Instant::now();
    near(again, ended, 20.0);
    let (at, _stream) = next(&first);
    near(ended, at, 0.1);
    assert!(first.try_recv().is_err() && listed.try_recv().is_err());
    assert!(unlisted.try_recv().is_err());
}

// INFERRED #115 RE-012-peer-ingress. Peers at 0x5a85a2c can spend the
// full RPC deadline before the separate wait at 0x5a86a00 starts.
#[test]
fn unavailable_peers_rpc_precedes_the_five_second_queue_delay() {
    use socket2::{Domain, Socket, Type};
    let node = genesis("no-rpc", &cluster());
    let incoming = accept(15);
    // Reserve this loopback port without listening so every dial is refused.
    let reserved = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    reserved.bind(&SocketAddrV4::new(ip(15), 4002).into()).unwrap();
    let _running = Node::start(&node, Some(16), &[15]);
    let (_, mut first) = next(&incoming);
    assert_eq!(read_frame(&mut first), frame(&greeting(false, Whole)));
    let refused = Instant::now();
    first.write_all(&frame(&[4])).unwrap();
    let (again, mut next_root) = next(&incoming);
    let elapsed = again.duration_since(refused);
    println!("unreachable Peers to next root: {elapsed:?}");
    assert!((14.95..16.0).contains(&elapsed.as_secs_f64()), "{elapsed:?}");
    assert_eq!(read_frame(&mut next_root), frame(&greeting(false, Whole)));
}

#[test]
fn a_node_that_does_not_listen_opens_no_stream() {
    let node = genesis("deaf", &cluster());
    let streams = accept(21);
    // The node keeps writing below its directory, so that must outlive it.
    let peer_dir = genesis("deaf-peer", &cluster());
    let peer = Node::start(&peer_dir, Some(22), &[]);
    let running = Node::start(&node, None, &[21, 22]);
    running.wait_for(&format!("loopback peer {}: in sync", ip(22)));
    assert!(streams.recv_timeout(Duration::from_secs(3)).is_err());
    drop(peer);
}

#[test]
fn two_nodes_follow_each_other() {
    let cluster = cluster();
    let (ahead, behind) = (genesis("ahead", &cluster), genesis("behind", &cluster));
    let blocks = vec![vec![b"one".to_vec()], vec![]];
    let (root, ..) = extend(&ahead, &cluster, cluster.genesis_qc(), blocks);
    let first = Node::start(&ahead, Some(31), &[32]);
    let second = Node::start(&behind, Some(32), &[31]);
    second.wait_for(&format!("synced to height=2 abci_root={root}"));
    second.wait_for(&format!("live stream from {}: open", ip(31)));
    first.wait_for(&format!("live stream from {}: open", ip(32)));
}

// INFERRED #115 RE-012-peer-ingress. 0x5a66fb1 drops the failed
// greeting socket before the two-second backoff at 0x5a66fbe.
#[test]
fn failed_greeting_closes_the_socket_before_redial() {
    let dir = genesis("half-close", &cluster());
    let peers = accept(41);
    let _node = Node::start(&dir, Some(42), &[41]);
    let (_, mut failed) = next(&peers);
    let expected = frame(&greeting(false, Whole));
    assert_eq!(read_frame(&mut failed), expected);
    failed.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let closed = Instant::now();
    failed.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(failed.read(&mut [0]).unwrap(), 0);
    println!("failed greeting closed after {:?}", closed.elapsed());
    let (at, mut retry) = next(&peers);
    assert!(at.duration_since(closed) >= Duration::from_millis(1950));
    assert_eq!(read_frame(&mut retry), expected);
    println!("replacement greeting after {:?}", at.duration_since(closed));
}
