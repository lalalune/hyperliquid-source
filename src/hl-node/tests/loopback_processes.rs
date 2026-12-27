#![cfg(target_os = "linux")]
//! Synchronize separate `hl-node` processes over loopback.

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Cancel, OrderAction};
use action_wire::user::{ContainerMode, SignedAction};
use bincode_fork::{ByteVec, encode_to_vec, standard};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{http_get, http_post};
use net_utils::{
    AbciStreamGreeting, ClientBlocksError, FramedTcpStream, GossipRpcRequest, GossipRpcResponse,
    GreetingHash,
};
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_consensus::verification_primitives;
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;

/// Every test process and node gets its own address, so the fixed ports of
/// concurrent runs do not collide.
fn ip(node: u8) -> Ipv4Addr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    Ipv4Addr::new(127, high | 0x80, low, node)
}

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-procs-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    /// Extend the stored chain to `height` and return its state root.
    fn fill(&self, chain: ChainName, height: u64, payload: u8) -> String {
        let mut engine = NodeEngine::open_or_restore(chain, &self.0.join("data")).unwrap();
        for height in engine.latest_height() + 1..=height {
            engine.apply_block(block(height, payload)).unwrap();
        }
        engine.persist_checkpoint().unwrap();
        engine.abci_state_root_hex()
    }
    fn stored_heights(&self) -> Vec<u64> {
        let Ok(entries) = fs::read_dir(self.0.join("data/checkpoint")) else {
            panic!("no checkpoint directory in {}", self.0.display());
        };
        let mut heights: Vec<u64> =
            entries.filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok()).collect();
        heights.sort_unstable();
        heights
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn block(height: u64, payload: u8) -> NodeBlock {
    NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload: vec![payload],
        evm_kvs_writes: vec![(height.to_le_bytes().to_vec(), vec![payload])],
    }
}

struct Node {
    child: Child,
    lines: Receiver<String>,
    http: SocketAddr,
}

impl Node {
    fn start(dir: &Dir, listen: Option<u8>, peers: &[u8]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
        command
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(["--chain", "Testnet", "run-non-validator"])
            .args(["--data-dir", "data", "--http-bind", "127.0.0.1:0", "--serve-info"])
            .stdout(Stdio::piped());
        if let Some(node) = listen {
            command.args(["--loopback-listen", &ip(node).to_string()]);
        }
        if !peers.is_empty() {
            let list: Vec<_> = peers.iter().map(|&node| ip(node).to_string()).collect();
            command.args(["--loopback-peers", &list.join(",")]);
        }
        let mut child = command.spawn().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap()).lines();
        let (send, lines) = channel();
        thread::spawn(move || out.map_while(Result::ok).try_for_each(|line| send.send(line)));
        let mut node = Self { child, lines, http: ([127, 0, 0, 1], 0).into() };
        let ready = node.wait_for("serving: bind=");
        node.http = ready.split("bind=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
        node
    }

    fn wait_for(&self, text: &str) -> String {
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(60)).expect(text);
            if line.contains(text) {
                return line;
            }
        }
    }

    fn health(&self) -> String {
        http_get(self.http, "/health").unwrap().body
    }

    /// Wait for `height`; its root must be `root` as soon as it is visible.
    fn reaches(&self, height: u64, root: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let health = self.health();
            if health.contains(&format!("\"height\":{height},")) {
                assert!(health.contains(root), "{health}");
                return;
            }
            assert!(Instant::now() < deadline, "height {height} not reached: {health}");
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn nodes_relay_blocks_and_recover_from_kills() {
    let (seed, relay, last) = (Dir::new("seed"), Dir::new("relay"), Dir::new("last"));
    // More than two request ranges of 100 blocks.
    let root = seed.fill(ChainName::Testnet, 205, 1);
    let seed_node = Node::start(&seed, Some(1), &[]);
    let relay_node = Node::start(&relay, Some(2), &[1]);
    // This node knows only the relay.
    let last_node = Node::start(&last, None, &[2]);
    relay_node.reaches(205, &root);
    last_node.reaches(205, &root);

    // The seed disappears. The others keep serving the same state.
    drop(seed_node);
    relay_node.wait_for("unavailable");
    relay_node.reaches(205, &root);

    // The last node is killed, and the seed returns with more blocks.
    drop(last_node);
    assert_eq!(last.stored_heights().last(), Some(&205));
    let root = seed.fill(ChainName::Testnet, 207, 1);
    let _seed_node = Node::start(&seed, Some(1), &[]);
    relay_node.reaches(207, &root);
    let last_node = Node::start(&last, None, &[2]);
    last_node.reaches(207, &root);
}

#[test]
fn peers_with_another_state_are_refused_and_do_not_block_a_good_one() {
    let (foreign, fork, good, node) =
        (Dir::new("foreign"), Dir::new("fork"), Dir::new("good"), Dir::new("node"));
    foreign.fill(ChainName::Mainnet, 9, 1);
    fork.fill(ChainName::Testnet, 8, 2);
    let root = good.fill(ChainName::Testnet, 5, 1);
    let start_root = node.fill(ChainName::Testnet, 3, 1);

    // The foreign seed is served in this process, because `Node` is on Testnet.
    let engine = NodeEngine::open_or_restore(ChainName::Mainnet, &foreign.0.join("data")).unwrap();
    let engine = std::sync::Arc::new(std::sync::RwLock::new(engine));
    hl_node::loopback_sync::serve(ip(11), &engine).unwrap();
    let _fork = Node::start(&fork, Some(12), &[]);

    let follower = Node::start(&node, None, &[11, 12, 13]);
    for peer in [11, 12] {
        follower.wait_for(&format!("{}: refused: blocks give state root", ip(peer)));
    }
    assert_eq!(node.stored_heights(), [3]);
    assert!(follower.health().contains(&start_root));

    let _good = Node::start(&good, Some(13), &[]);
    follower.reaches(5, &root);
    follower.wait_for(&format!("{}: in sync", ip(13)));
    drop(follower);
    let follower = Node::start(&node, None, &[]);
    follower.reaches(5, &root);
}

fn framed(stream: TcpStream) -> FramedTcpStream {
    FramedTcpStream::new(stream, 1 << 20, 1 << 20).unwrap()
}

/// A peer that states height 4 and answers each block request with `reply`.
fn hostile_peer(node: u8, reply: fn(TcpStream)) {
    let greetings = TcpListener::bind((ip(node), 3999)).unwrap();
    let requests = TcpListener::bind((ip(node), 4002)).unwrap();
    thread::spawn(move || {
        for stream in greetings.incoming() {
            let mut stream = framed(stream.unwrap());
            let _: Result<AbciStreamGreeting, _> = stream.recv_limited_bincode(4096);
            let hash = GreetingHash::Signatures {
                first: [7; 32],
                left: Vec::new(),
                right: Vec::new(),
                last: [7; 32],
            };
            let _ = stream.send_bincode(AbciStreamGreeting::Kind0 {
                blob: ByteVec(vec![7; 32]),
                height: 4,
                hash: Box::new(hash),
            });
        }
    });
    thread::spawn(move || requests.incoming().for_each(|stream| reply(stream.unwrap())));
}

fn send_blocks(stream: TcpStream, blocks: &[NodeBlock]) {
    let mut stream = framed(stream);
    let _: Result<GossipRpcRequest, _> = stream.recv_limited_bincode(4096);
    let rows = blocks.iter().map(|b| ByteVec(encode_to_vec(b, standard()).unwrap())).collect();
    let _ = stream.send_bincode(GossipRpcResponse::ClientBlocks(Ok(rows)));
}

fn rpc_from(source: u8, server: u8) -> TcpStream {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket
        .bind(&SocketAddr::from((ip(source), 0)).into())
        .unwrap();
    socket
        .connect(&SocketAddr::from((ip(server), 4002)).into())
        .unwrap();
    let stream: TcpStream = socket.into();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
}

#[test]
fn gossip_permits_are_held_during_decode_and_unknown_sources_cannot_read_blocks() {
    let dir = Dir::new("admit");
    dir.fill(ChainName::Testnet, 3, 1);
    let _server = Node::start(&dir, Some(31), &[]);
    let first = rpc_from(32, 31);
    let second = rpc_from(32, 31);
    // The ordinary pool allows two requests from this address. A third
    // is refused before it sends any bytes, not after the read timeout.
    let mut third = rpc_from(32, 31);
    match third.read(&mut [0]) {
        Ok(0) => {}
        Err(err) if err.kind() == ErrorKind::ConnectionReset => {}
        other => panic!("third connection was not refused: {other:?}"),
    }
    let mut client = framed(rpc_from(33, 31));
    client
        .send_bincode(GossipRpcRequest::ClientBlocks {
            start_height: 1,
            end_height: 1,
        })
        .unwrap();
    let reply: GossipRpcResponse = client.recv_limited_bincode(4096).unwrap();
    assert!(matches!(
        reply,
        GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::PeerOnlyRequest))
    ));
    for stream in [first, second] {
        let mut client = framed(stream);
        client.send_bincode(GossipRpcRequest::Status).unwrap();
        let reply: GossipRpcResponse = client.recv_limited_bincode(4096).unwrap();
        assert!(matches!(reply, GossipRpcResponse::GossipStatus(Some(_))));
    }
}

#[test]
fn hostile_replies_leave_the_state_unchanged() {
    let dir = Dir::new("hostile");
    let root = dir.fill(ChainName::Testnet, 3, 1);
    // A valid next block under a false root, a gap, a short range, noise,
    // an oversized frame header, and silence.
    hostile_peer(21, |s| send_blocks(s, &[block(4, 1)]));
    hostile_peer(22, |s| send_blocks(s, &[block(5, 1)]));
    hostile_peer(23, |s| send_blocks(s, &[]));
    hostile_peer(24, |mut s| drop(s.write_all(b"\0\0\0\x04\0junk")));
    hostile_peer(25, |mut s| drop(s.write_all(&[0xff; 64])));
    hostile_peer(26, |s| {
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(60));
            drop(s);
        });
    });
    let node = Node::start(&dir, Some(20), &[21, 22, 23, 24, 25, 26]);
    // Four silent clients fill two separate per-address pools. The
    // independent reader below still uses the exact 127.0.0.1 exception.
    let _silent = [27, 27, 28, 28].map(|source| rpc_from(source, 20));
    for (peer, text) in [
        (21, "refused: blocks give state root"),
        (22, "unavailable: "),
        (23, "unavailable: incomplete block range"),
        (24, "unavailable: "),
        (25, "unavailable: "),
    ] {
        node.wait_for(&format!("{}: {text}", ip(peer)));
    }
    // The node is now waiting for the silent peer and still answers.
    let asked = Instant::now();
    assert!(node.health().contains(&root));
    let mut client = framed(TcpStream::connect((ip(20), 4002)).unwrap());
    for (start_height, end_height, rows) in [(1, 3, Some(3)), (3, 4, None), (3, 2, None), (0, 1, None), (1, 101, None)] {
        client.send_bincode(GossipRpcRequest::ClientBlocks { start_height, end_height }).unwrap();
        let GossipRpcResponse::ClientBlocks(reply) = client.recv_limited_bincode(1 << 20).unwrap()
        else {
            panic!("unexpected reply");
        };
        assert_eq!(reply.ok().map(|blocks| blocks.len()), rows, "{start_height}..={end_height}");
        client = framed(TcpStream::connect((ip(20), 4002)).unwrap());
    }
    assert!(asked.elapsed() < Duration::from_secs(4), "{:?}", asked.elapsed());
    node.wait_for(&format!("{}: unavailable: ", ip(26)));
    drop(node);
    assert_eq!(dir.stored_heights(), [3]);
    assert_eq!(dir.fill(ChainName::Testnet, 3, 1), root);
}

#[test]
fn a_signed_cancel_reaches_a_follower_and_survives_its_kill() {
    const NOW: u64 = 1_735_689_600_000;
    let (seed, node) = (Dir::new("cancel-seed"), Dir::new("cancel-node"));
    let body = OrderAction::Cancel { cancels: vec![Cancel { asset: 7, oid: 1 }], f: false }
        .encode(ContainerMode::Map)
        .unwrap();
    // Any well-formed signature recovers to an address. It gets the orders.
    let mut signature = [1; 65];
    signature[64] = 27;
    let action = SignedAction {
        signature,
        vault_address: None,
        action: &body,
        is_frontend: false,
        nonce: NOW,
        expires_after: None,
    };
    let curve = verification_primitives().curve;
    let user = action.recover_named_signer(ChainSelector::Testnet, &curve).unwrap();

    // Both nodes begin with a checkpoint that has two orders.
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &seed.0.join("data")).unwrap();
    // Asset 7 needs a real market descriptor for the openOrders serializer.
    for asset in 0..=7 {
        engine.perps_mut().markets.push(hl_node::perp_ledger::PerpMarket {
            name: format!("COIN{asset}"),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 100,
            mark_px: 100,
        });
    }
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    for oid in [1, 2] {
        let request = InsertOrderRequest {
            oid,
            user,
            side: Side::Bid,
            limit_px: Px(100),
            sz: Sz(5),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: 1,
            cloid: None,
            builder: None,
        };
        let mut risk = UnboundedRiskOracle::default();
        engine.books_mut().insert_order(7, request, &mut risk, &mut NoopOverflowSink).unwrap();
    }
    engine.apply_block(block(1, 1)).unwrap();
    let checkpoint = engine.persist_checkpoint().unwrap();
    let copy = node.0.join("data/checkpoint").join(checkpoint.file_name().unwrap());
    fs::create_dir_all(&copy).unwrap();
    for file in fs::read_dir(&checkpoint).unwrap().map(Result::unwrap) {
        fs::copy(file.path(), copy.join(file.file_name())).unwrap();
    }
    let start = engine.abci_state_root_hex();

    let tx_payload = encode_payload(NOW, &[action]).unwrap();
    engine.apply_block(NodeBlock { tx_payload, ..block(2, 1) }).unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Cancelled(vec![Ok(1)])]);
    engine.persist_checkpoint().unwrap();
    let root = engine.abci_state_root_hex();
    drop(engine);

    let orders = |node: &Node| {
        let query = format!(r#"{{"type":"openOrders","user":"{}"}}"#, format_hex_20(&user));
        let reply = http_post(node.http, "/info", &query).unwrap();
        assert_eq!(reply.status_code, 200, "{}", reply.body);
        [1, 2].map(|oid| reply.body.contains(&format!("\"oid\":{oid}")))
    };
    let follower = Node::start(&node, None, &[32]);
    follower.reaches(1, &start);
    assert_eq!(orders(&follower), [true, true]);
    let _seed = Node::start(&seed, Some(32), &[]);
    follower.reaches(2, &root);
    assert_eq!(orders(&follower), [false, true]);
    drop(follower);
    let follower = Node::start(&node, None, &[]);
    follower.reaches(2, &root);
    assert_eq!(orders(&follower), [false, true]);
}

#[test]
fn listening_follower_without_stakes_respects_peer_only_gate_and_admits_via_dial_back() {
    // 1. Against a server that only admits port-4001 peers (ClientBlocksServer
    //    has no 4001 or non-quorum admission), a listening follower without stakes
    //    must dial from its listening address and get PeerOnlyRequest, not sneak
    //    through as 127.0.0.1.
    let seed_dir = Dir::new("no-stakes-gate-seed");
    let follower_dir = Dir::new("no-stakes-gate-follower");
    seed_dir.fill(ChainName::Testnet, 3, 1);
    let seed_engine = std::sync::Arc::new(std::sync::RwLock::new(
        NodeEngine::open_or_restore(ChainName::Testnet, &seed_dir.0.join("data")).unwrap(),
    ));
    let _server = hl_node::loopback_sync::serve_client_blocks(ip(41), &seed_engine).unwrap();
    let follower = Node::start(&follower_dir, Some(42), &[41]);
    let line = follower.wait_for(&format!("loopback peer {}: ", ip(41)));
    assert!(line.ends_with("unavailable: Peer-only request"), "{line}");
    drop(follower);
    assert_eq!(
        NodeEngine::open_or_restore(ChainName::Testnet, &follower_dir.0.join("data"))
            .unwrap()
            .latest_height(),
        0
    );

    // 2. Against a non-quorum server, a non-listening source that sends a 3999
    //    greeting still fails dial-back (nothing listens on its 4002/3999) and
    //    remains rejected with PeerOnlyRequest on 4002.
    let plain_seed = Dir::new("no-stakes-admit-seed");
    let root = plain_seed.fill(ChainName::Testnet, 4, 1);
    let _plain_server = Node::start(&plain_seed, Some(43), &[]);
    {
        use socket2::{Domain, Socket, Type};
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
        socket.bind(&SocketAddr::from((ip(44), 0)).into()).unwrap();
        socket.connect(&SocketAddr::from((ip(43), 3999)).into()).unwrap();
        let mut abci = framed(socket.into());
        abci.send_bincode(AbciStreamGreeting::Kind0 {
            blob: ByteVec(vec![0; 32]),
            height: 0,
            hash: Box::new(GreetingHash::Signatures {
                first: [0; 32],
                left: Vec::new(),
                right: Vec::new(),
                last: [0; 32],
            }),
        })
        .unwrap();
        let _: AbciStreamGreeting = abci.recv_limited_bincode(4096).unwrap();
    }
    let mut rpc = framed(rpc_from(44, 43));
    rpc.send_bincode(GossipRpcRequest::ClientBlocks {
        start_height: 1,
        end_height: 1,
    })
    .unwrap();
    let reply: GossipRpcResponse = rpc.recv_limited_bincode(4096).unwrap();
    assert!(matches!(
        reply,
        GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::PeerOnlyRequest))
    ));

    // 3. A real listening follower without stakes (serving 4002 + 3999 on its
    //    listening address) passes dial-back and syncs from the non-quorum server.
    let relay_dir = Dir::new("no-stakes-admit-relay");
    let relay = Node::start(&relay_dir, Some(45), &[43]);
    relay.reaches(4, &root);
}
