#![cfg(target_os = "linux")]
//! `hl-node` processes exchange #115 `Client` records over loopback.
//!
//! The bytes on the sockets are compared with `wire.tsv` of
//! `RE-012-i11360-client-records-between-processes`, whose `verify.py` runs the
//! #115 readers and writers over the same rows. Set `HL_WIRE_OUT` to write the
//! bytes of a run to a file instead.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bincode_fork::{encode_to_vec, standard};
use global_constants::ChainName;
use hl_node::client_block_sync::encode_client_blocks_reply;
use hl_node::engine::NodeEngine;
use hl_node::http_server::http_get;
use hl_node::nv_state;
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
use net_utils::{
    ClientBlocksError, FramedTcpStream, GossipRpcRequest, GossipRpcResponse, PeerEntry,
};
use node115_client_block_success::{Client, QuorumCertificate};
use node115_consensus::nested_certificate::history::Rounds;
use node115_consensus::nested_certificate::stake::StakeMap;
use node115_staking::delegation::ActiveValidatorStake;
use node115_staking::jailing::JailingTime;
use node115_staking::snapshot::history::HistoryRows;
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};

mod qc_cluster;
use qc_cluster::TestCluster;

const WIRE: &str = include_str!(
    "../../../research/work-items/RE-012-i11360-client-records-between-processes/wire.tsv"
);

/// The keys whose profiles #115 reads on Testnet (`0x46f3fc0`). Without them it
/// adds four voters of its own, and nobody else reaches a quorum.
const OWNERS: [[u8; 20]; 4] = [
    *b"\x17\x20\x54\xcf\xc0\x1b\x32\xef\xfe\x0b\xf6\xaf\x7a\x15\xb3\x6e\x1a\xd7\x30\xb3",
    *b"\x3c\x83\xa5\xca\xe3\x2a\x05\xe8\x8c\xa6\xa0\x35\x0e\xdb\x54\x01\x94\x85\x1a\x76",
    *b"\x4d\xbf\x39\x4d\xa4\xb3\x48\xb8\x8e\x80\x90\xd2\x20\x51\xaf\x83\xe4\xcb\xae\xf4",
    *b"\x94\x6b\xf3\x13\x5c\x7d\x15\xe4\x46\x2b\x51\x0f\x74\xb6\xe3\x04\xaa\xbb\x5b\x21",
];

/// Every test process and node gets its own address.
fn ip(node: u8) -> Ipv4Addr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    Ipv4Addr::new(127, high | 0x80, low, node)
}

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-records-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0.join("data")).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Four signers with 250 of 1000 each, which is what #115 makes of any four
/// equal stakes of `OWNERS`.
fn cluster() -> TestCluster {
    let stakes = [(0x11, 250), (0x22, 250), (0x33, 250), (0x44, 250)];
    let mut cluster = TestCluster::with_stakes(&stakes, [1, 0], 0.001);
    cluster.extra_members = cluster.validators.iter().map(|v| v.address).collect();
    cluster
}

/// A node directory whose state has the validators of `cluster`.
fn genesis(label: &str, cluster: &TestCluster) -> Dir {
    let dir = Dir::new(label);
    let mut engine = dir.open();
    let mut validators = engine.validators_mut();
    for (owner, validator) in OWNERS.into_iter().zip(&cluster.validators) {
        let profile = ValidatorProfileInput {
            node_ip: [192, 0, 2, 1],
            name: "test".into(),
            description: String::new(),
            commission_bps: 0,
            disable_delegations: false,
            signer: validator.address,
        };
        let at = JailingTime::new(739_000, 0, 0);
        let row = RegisteredValidator {
            profile,
            registered_at: at,
            last_signer_or_ip_change: at,
            total_delegated: 0,
        };
        validators.validators.insert(owner, row);
    }
    drop(validators);
    let stake = ActiveValidatorStake {
        epoch_min_stake: 7,
        current_stake: 9,
    };
    let row = StakeRow {
        limit: None,
        active: OWNERS.map(|owner| (owner, stake)).into(),
    };
    let mut epochs = engine.epochs_mut();
    (epochs.period, epochs.n_keep) = (1000, 30);
    epochs.history.rows = HistoryRows::Ring([(0, row)].into());
    drop(epochs);
    engine.l1_validators_mut().members = OWNERS.into();
    engine.persist_checkpoint().unwrap();
    dir
}

/// Extend the stored chain with blocks of these transactions. Returns the state
/// root, the blocks, and the certificate for the last one.
fn extend(
    dir: &Dir,
    cluster: &TestCluster,
    parent: QuorumCertificate,
    transactions: Vec<Vec<Vec<u8>>>,
) -> (String, Vec<Client>, QuorumCertificate) {
    let mut engine = dir.open();
    let (clients, last) = cluster.build_qc_chain(parent, transactions, &[0, 1, 2]);
    engine
        .apply_verified_clients(clients.clone(), &cluster.execution())
        .unwrap();
    engine.persist_checkpoint().unwrap();
    (engine.abci_state_root_hex(), clients, last)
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
            .args([
                "--data-dir",
                "data",
                "--http-bind",
                "127.0.0.1:0",
                "--serve-info",
            ])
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
        thread::spawn(move || {
            out.map_while(Result::ok)
                .try_for_each(|line| send.send(line))
        });
        let mut node = Self {
            child,
            lines,
            http: ([127, 0, 0, 1], 0).into(),
        };
        let ready = node.wait_for("serving: bind=");
        node.http = ready
            .split("bind=")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        node
    }

    fn wait_for(&self, text: &str) -> String {
        let mut seen = Vec::new();
        loop {
            let Ok(line) = self.lines.recv_timeout(Duration::from_secs(60)) else {
                panic!("{text:?} not printed; output:\n{}", seen.join("\n"));
            };
            if line.contains(text) {
                return line;
            }
            seen.push(line);
        }
    }

    fn health(&self) -> String {
        http_get(self.http, "/health").unwrap().body
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What each side of one connection sent.
type Exchange = (Vec<u8>, Vec<u8>);

/// Pass the ports 3999 and 4002 of `node` on to `target`, and keep the bytes of
/// 4002. `alter` may change what the target sends.
fn proxy(node: u8, target: u8, alter: fn(&mut Vec<u8>)) -> Arc<Mutex<Vec<Exchange>>> {
    let kept = Arc::new(Mutex::new(Vec::new()));
    for port in [3999, 4002] {
        let listener = TcpListener::bind((ip(node), port)).unwrap();
        let kept = Arc::clone(&kept);
        thread::spawn(move || {
            for client in listener.incoming() {
                let mut client = client.unwrap();
                let Ok(mut server) = TcpStream::connect((ip(target), port)) else {
                    continue;
                };
                // One request and one reply. The server closes after its reply.
                let request = read_frame(&mut client);
                server.write_all(&request).unwrap();
                let mut reply = Vec::new();
                let _ = server.read_to_end(&mut reply);
                if port == 4002 {
                    alter(&mut reply);
                    kept.lock().unwrap().push((request, reply.clone()));
                }
                let _ = client.write_all(&reply);
            }
        });
    }
    kept
}

fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut frame = vec![0; 5];
    stream.read_exact(&mut frame).unwrap();
    let size = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    frame.resize(5 + size, 0);
    stream.read_exact(&mut frame[5..]).unwrap();
    frame
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.push(0);
    out.extend(body);
    out
}

/// Dial from the address of `source`, or from 127.0.0.1.
fn dial(source: Option<u8>, server: u8, port: u16) -> TcpStream {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let source = source.map_or(Ipv4Addr::LOCALHOST, ip);
    socket.bind(&SocketAddr::from((source, 0)).into()).unwrap();
    socket
        .connect(&SocketAddr::from((ip(server), port)).into())
        .unwrap();
    let stream: TcpStream = socket.into();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
}

/// Send one message, and read one frame. `None` if the server closed instead.
fn exchange(stream: &mut TcpStream, message: &[u8]) -> Option<Vec<u8>> {
    let closed = |kind| matches!(kind, ErrorKind::ConnectionReset | ErrorKind::BrokenPipe);
    match stream.write_all(&frame(message)) {
        Ok(()) => {}
        Err(error) if closed(error.kind()) => return None,
        Err(error) => panic!("{error}"),
    }
    match stream.peek(&mut [0]) {
        Ok(0) => None,
        Ok(_) => Some(read_frame(stream)),
        Err(error) if closed(error.kind()) => None,
        Err(error) => panic!("{error}"),
    }
}

fn greeting(send_abci: bool, broadcast_group: BroadcastGroup) -> Vec<u8> {
    encode_to_vec(
        TcpGreeting {
            send_abci,
            broadcast_group,
            id: TcpId::Live,
        },
        standard(),
    )
    .unwrap()
}

/// Be a peer that #115 can dial back: 4002 answers one request, 4001 accepts.
fn answer_dial_back(node: u8) {
    let rpc = TcpListener::bind((ip(node), 4002)).unwrap();
    let gossip = TcpListener::bind((ip(node), 4001)).unwrap();
    thread::spawn(move || {
        for stream in rpc.incoming() {
            let mut stream = FramedTcpStream::new(stream.unwrap(), 1000, 1000).unwrap();
            let request: GossipRpcRequest = stream.recv_limited_bincode(1000).unwrap();
            assert_eq!(request, GossipRpcRequest::Peers);
            stream
                .send_bincode(GossipRpcResponse::Peers(Vec::new()))
                .unwrap();
        }
    });
    thread::spawn(move || gossip.incoming().for_each(drop));
}

/// Rows of `wire.tsv`: name, port, sender, frame.
#[derive(Default)]
struct Wire(String);

impl Wire {
    fn row(&mut self, name: &str, port: u16, sender: &str, frame: &[u8]) {
        write!(self.0, "{name}\t{port}\t{sender}\t").unwrap();
        frame
            .iter()
            .for_each(|byte| write!(self.0, "{byte:02x}").unwrap());
        self.0.push('\n');
    }

    /// The rows must be those of the packet with the same `group`.
    fn check(self, group: &str) {
        if let Some(path) = std::env::var_os("HL_WIRE_OUT") {
            fs::write(Path::new(&path).join(format!("{group}.tsv")), self.0).unwrap();
            return;
        }
        let prefix = format!("{group}/");
        let expected: Vec<_> = WIRE
            .lines()
            .filter(|line| line.starts_with(&prefix))
            .collect();
        assert_eq!(self.0.lines().collect::<Vec<_>>(), expected);
    }
}

#[test]
fn the_state_gives_the_stakes_that_blocks_are_checked_against() {
    let cluster = cluster();
    let dir = genesis("stakes", &cluster);
    let (state, publisher) = nv_state::from_checkpoint(&dir.open()).unwrap();
    assert_eq!(state.context.pair, [1, 0]);
    assert_eq!(state.context.quorum_fraction_bits, 0.001_f64.to_bits());
    assert_eq!((state.history.base, state.history.execution), (0, 0));
    assert_eq!((publisher.stakes_through, publisher.jailed_through), (0, 0));
    let signers: BTreeSet<_> = cluster.validators.iter().map(|v| v.address).collect();
    assert_eq!(state.proposers.extra_members, signers);
    assert_eq!(state.proposers.jailed, [(0, BTreeSet::new())].into());
    let Rounds::Tree(rounds) = &state.history.rounds else {
        panic!()
    };
    let set = &rounds[&0];
    assert_eq!(
        (rounds.len(), set.validator_count, &set.validators),
        (1, 4, &signers)
    );
    let StakeMap::Ring { rows, .. } = &set.stakes else {
        panic!()
    };
    let rows: Vec<_> = rows.iter().map(|row| (row.key, row.weight)).collect();
    assert_eq!(
        rows,
        cluster
            .validators
            .iter()
            .map(|v| (v.address, 250))
            .collect::<Vec<_>>()
    );

    // Later rows arrive after blocks. The row that was known does not change.
    extend(
        &dir,
        &cluster,
        cluster.genesis_qc(),
        vec![vec![], vec![], vec![]],
    );
    let mut engine = dir.open();
    let stake = |weight| ActiveValidatorStake {
        epoch_min_stake: weight,
        current_stake: 0,
    };
    let row = |weights: [u64; 4]| StakeRow {
        limit: None,
        active: OWNERS.into_iter().zip(weights.map(stake)).collect(),
    };
    let rows = [(0, row([1, 1, 1, 9])), (2, row([2, 1, 1, 0]))];
    engine.epochs_mut().history.rows = HistoryRows::Ring(rows.into());
    let (mut state, mut publisher) = (state, publisher);
    let first = state.history.rounds.clone();
    nv_state::publish(&engine, &mut publisher, &mut state);
    assert_eq!((state.history.execution, publisher.stakes_through), (3, 2));
    let (Rounds::Tree(rounds), Rounds::Tree(first)) = (&state.history.rounds, &first) else {
        panic!()
    };
    assert_eq!((rounds.len(), &rounds[&0]), (2, &first[&0]));
    let StakeMap::Ring { rows, .. } = &rounds[&2].stakes else {
        panic!()
    };
    // Shares of 1000 are 500, 250, 250 and 0. All but the largest hold less than
    // two thirds, so each key gets 3 * 500 + 2 * 1000 - 3 * 1000 + 1 (`0x4225406`).
    let rows: BTreeMap<_, _> = rows.iter().map(|row| (row.key, row.weight)).collect();
    assert_eq!(
        cluster
            .validators
            .iter()
            .map(|v| rows[&v.address])
            .collect::<Vec<_>>(),
        [1001, 751, 751, 501]
    );

    // A state without stakes has nothing to check a block against.
    assert!(nv_state::from_checkpoint(&Dir::new("no-stakes").open()).is_none());
}

#[test]
fn records_pass_between_processes_and_reach_a_live_stream() {
    let cluster = cluster();
    let (seed, relay, last) = (
        genesis("seed", &cluster),
        genesis("relay", &cluster),
        genesis("last", &cluster),
    );
    let txs = |texts: &[&str]| texts.iter().map(|text| text.as_bytes().to_vec()).collect();
    let (root, mut clients, qc) = extend(
        &seed,
        &cluster,
        cluster.genesis_qc(),
        vec![txs(&["one"]), txs(&[]), txs(&["two", "three"])],
    );
    let mut wire = Wire::default();

    // The relay reads the seed through a proxy, and the last node only knows
    // the relay.
    let mut seed_node = Node::start(&seed, Some(1), &[]);
    let kept = proxy(2, 1, |_| {});
    let relay_node = Node::start(&relay, Some(3), &[2]);
    relay_node.wait_for(&format!("synced to height=3 abci_root={root}"));
    let last_node = Node::start(&last, None, &[3]);
    last_node.wait_for(&format!("synced to height=3 abci_root={root}"));
    let first = std::mem::take(&mut *kept.lock().unwrap());
    for ((request, reply), name) in first.iter().zip(["status", "blocks-1-3"]) {
        wire.row(&format!("sync/{name}"), 4002, "dialer", request);
        wire.row(&format!("sync/{name}"), 4002, "listener", reply);
    }

    // Two live streams, one for each group of #115.
    let mut streams = Vec::new();
    for (node, group) in [
        (4, BroadcastGroup::Default),
        (5, BroadcastGroup::SplitClientBlocks),
    ] {
        answer_dial_back(node);
        let mut stream = dial(Some(node), 3, 4001);
        let request = greeting(false, group);
        let name = format!("sync/greeting-{}", group as u8);
        wire.row(&name, 4001, "dialer", &frame(&request));
        wire.row(
            &name,
            4001,
            "listener",
            &exchange(&mut stream, &request).unwrap(),
        );
        streams.push(stream);
    }
    let mut rpc = dial(Some(4), 3, 4002);
    let request = encode_to_vec(GossipRpcRequest::Peers, standard()).unwrap();
    let reply = exchange(&mut rpc, &request).unwrap();
    // One stream each. The periodic check that sets the flag has not run.
    let live = |node| PeerEntry {
        ip: ip(node),
        is_validator: false,
        value: 1,
    };
    let expected = GossipRpcResponse::Peers(vec![live(4), live(5)]);
    assert_eq!(reply, frame(&encode_to_vec(expected, standard()).unwrap()));

    // The seed returns with two more blocks, which reach every node.
    drop(seed_node);
    let (root, more, _) = extend(&seed, &cluster, qc, vec![txs(&["four"]), txs(&[])]);
    clients.extend(more);
    kept.lock().unwrap().clear();
    seed_node = Node::start(&seed, Some(1), &[]);
    let synced = format!("synced to height=5 abci_root={root}");
    relay_node.wait_for(&synced);
    last_node.wait_for(&synced);
    let (request, reply) = {
        let kept = kept.lock().unwrap();
        // The one request for blocks. The others ask for the status.
        kept.iter()
            .find(|(request, _)| request[5] == 0)
            .unwrap()
            .clone()
    };
    wire.row("sync/blocks-4-5", 4002, "dialer", &request);
    wire.row("sync/blocks-4-5", 4002, "listener", &reply);
    for (group, stream) in streams.iter_mut().enumerate() {
        for round in [4, 5] {
            wire.row(
                &format!("sync/stream-{group}-{round}"),
                4001,
                "listener",
                &read_frame(stream),
            );
        }
    }

    // A live peer may read blocks. It gets the records of the seed unchanged.
    let request = GossipRpcRequest::ClientBlocks {
        start_height: 1,
        end_height: 5,
    };
    let request = encode_to_vec(request, standard()).unwrap();
    let mut rpc = dial(Some(4), 3, 4002);
    let mut rpc = {
        rpc.write_all(&frame(&request)).unwrap();
        FramedTcpStream::new(rpc, 1 << 20, 1 << 20).unwrap()
    };
    let expected = encode_client_blocks_reply(&clients.iter().collect::<Vec<_>>()).unwrap();
    assert_eq!(rpc.recv_bytes(None, None).unwrap(), expected);

    // Both peers leave, and the relay forgets them.
    drop(streams);
    let deadline = Instant::now() + Duration::from_secs(30);
    let nobody = frame(&encode_to_vec(GossipRpcResponse::Peers(Vec::new()), standard()).unwrap());
    while exchange(&mut dial(None, 3, 4002), &[1]).unwrap() != nobody {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(50));
    }
    drop(seed_node);
    wire.check("sync");
}

#[test]
fn more_blocks_than_one_request_holds_pass_between_processes() {
    let cluster = cluster();
    let (seed, node) = (genesis("long-seed", &cluster), genesis("long", &cluster));
    // A #115 batch holds at most 100 blocks without a commit proof.
    let mut qc = cluster.genesis_qc();
    let mut root = String::new();
    for _ in 0..3 {
        let blocks = (0..70).map(|n| vec![vec![n; 40]]).collect();
        (root, _, qc) = extend(&seed, &cluster, qc, blocks);
    }
    let _seed_node = Node::start(&seed, Some(11), &[]);
    let kept = proxy(12, 11, |_| {});
    let running = Node::start(&node, None, &[12]);
    running.wait_for(&format!("synced to height=210 abci_root={root}"));
    let kept = kept.lock().unwrap();
    let requests: Vec<_> = kept.iter().map(|(request, _)| &request[5..]).collect();
    assert_eq!(
        requests[1..4],
        [&[0, 1, 100][..], &[0, 101, 200], &[0, 201, 210]]
    );
    drop(running);
    // The records are part of the checkpoint.
    assert_eq!(node.open().verified_client_bounds(), Some((0, 210)));
}

#[test]
fn a_record_changed_on_the_way_is_refused() {
    let cluster = cluster();
    let (seed, node) = (genesis("honest", &cluster), genesis("wary", &cluster));
    let (root, ..) = extend(
        &seed,
        &cluster,
        cluster.genesis_qc(),
        vec![vec![b"tx".to_vec()]],
    );
    let _seed_node = Node::start(&seed, Some(21), &[]);
    // The last byte of the only transaction, which no codec check covers.
    let kept = proxy(22, 21, |reply| {
        if reply[5] == 0 {
            let last = reply.len() - 1;
            reply[last] ^= 1;
        }
    });
    let running = Node::start(&node, None, &[22, 21]);
    let line = running.wait_for(&format!("{}: refused", ip(22)));
    assert!(line.contains("InvalidAttachment"), "{line}");
    assert!(
        kept.lock()
            .unwrap()
            .iter()
            .any(|(request, _)| request[5] == 0)
    );
    // The same record is accepted from the peer that did not change it.
    running.wait_for(&format!(
        "synced to height=1 abci_root={root} from {}",
        ip(21)
    ));
    assert!(running.health().contains(&root));
}

#[test]
fn each_limit_gives_the_answer_of_node_115() {
    use BroadcastGroup::Default as Whole;
    let cluster = cluster();
    let (seed, empty) = (
        genesis("limits", &cluster),
        genesis("limits-empty", &cluster),
    );
    let (_, clients, _) = extend(
        &seed,
        &cluster,
        cluster.genesis_qc(),
        vec![vec![b"tx".to_vec()]],
    );
    let _node = Node::start(&seed, Some(31), &[]);
    let _empty = Node::start(&empty, Some(32), &[]);
    let mut wire = Wire::default();
    let mut row = |name: &str, port, request: &[u8], reply: Option<Vec<u8>>| {
        wire.row(&format!("limits/{name}"), port, "dialer", &frame(request));
        // An empty frame stands for a close without a reply.
        wire.row(
            &format!("limits/{name}"),
            port,
            "listener",
            &reply.unwrap_or_default(),
        );
    };

    // 4001. Without a quorum a state request is answered before the dial back.
    let state = greeting(true, Whole);
    let live = greeting(false, Whole);
    row(
        "no-quorum",
        4001,
        &state,
        exchange(&mut dial(Some(50), 32, 4001), &state),
    );
    // This address does not answer the dial back.
    row(
        "not-verified",
        4001,
        &live,
        exchange(&mut dial(Some(50), 31, 4001), &live),
    );
    (41..=49).for_each(answer_dial_back);
    // One state request per address in a UTC interval of ten minutes. A run may
    // cross the end of one.
    let answers: Vec<_> = (0..3)
        .map(|_| exchange(&mut dial(Some(41), 31, 4001), &state).unwrap())
        .collect();
    assert_eq!(answers[0], frame(&[2]));
    let limited = answers
        .iter()
        .find(|&answer| *answer != answers[0])
        .unwrap();
    row("state-rate", 4001, &state, Some(limited.clone()));
    // Two streams for one address, and eight addresses.
    let mut open = Vec::new();
    for node in [41, 41, 42, 43, 44, 45, 46, 47] {
        let mut stream = dial(Some(node), 31, 4001);
        assert_eq!(exchange(&mut stream, &live), Some(frame(&[3])));
        open.push(stream);
    }
    row(
        "third-stream",
        4001,
        &live,
        exchange(&mut dial(Some(41), 31, 4001), &live),
    );
    let mut stream = dial(Some(48), 31, 4001);
    assert_eq!(exchange(&mut stream, &live), Some(frame(&[3])));
    row(
        "ninth-address",
        4001,
        &live,
        exchange(&mut dial(Some(49), 31, 4001), &live),
    );
    // One leaves, and the ninth fits.
    stream.shutdown(Shutdown::Both).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while exchange(&mut dial(Some(49), 31, 4001), &live) != Some(frame(&[3])) {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(50));
    }

    // 4002. Two connections for one address, and sixteen in all.
    let held: Vec<_> = (60..68)
        .flat_map(|node| [node; 2])
        .map(|node| dial(Some(node), 31, 4002))
        .collect();
    thread::sleep(Duration::from_millis(200));
    row(
        "connections",
        4002,
        &[2],
        exchange(&mut dial(Some(68), 31, 4002), &[2]),
    );
    drop(held);
    thread::sleep(Duration::from_millis(500));

    // 10,000 blocks and 1,000 connections per address in a UTC minute.
    let blocks = GossipRpcRequest::ClientBlocks {
        start_height: 1,
        end_height: 100,
    };
    let blocks = encode_to_vec(blocks, standard()).unwrap();
    let limited = GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::RateLimited));
    let limited = frame(&encode_to_vec(limited, standard()).unwrap());
    let seconds = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            % 60
    };
    if seconds() > 40 {
        thread::sleep(Duration::from_secs(61 - seconds()));
    }
    // The server may still hold the two permits of the address when it has
    // replied. That closes a connection too, so a close counts if it lasts.
    let ask = |source, request: &[u8]| {
        (0..5).find_map(|attempt| {
            thread::sleep(Duration::from_millis(20 * attempt));
            exchange(&mut dial(source, 31, 4002), request)
        })
    };
    let served = (0..)
        .find(|_| ask(None, &blocks).unwrap() == limited)
        .unwrap();
    assert_eq!(served, 100);
    row("block-rate", 4002, &blocks, Some(limited));
    row("stranger", 4002, &blocks, ask(Some(70), &blocks));
    // The stream of 42 is open, so it is no stranger, and may read block 1.
    let one = GossipRpcRequest::ClientBlocks {
        start_height: 1,
        end_height: 1,
    };
    let one = encode_to_vec(one, standard()).unwrap();
    let reply = ask(Some(42), &one).unwrap();
    assert_eq!(
        reply[5..],
        encode_client_blocks_reply(&[&clients[0]]).unwrap()
    );
    assert_eq!(ask(Some(70), &one).unwrap().len(), 5 + 3);
    // Every dial counts, also one that is closed for want of a permit.
    let replies: Vec<_> = (0..1010)
        .map(|_| exchange(&mut dial(Some(71), 31, 4002), &[1]).is_some())
        .collect();
    assert!(replies[1000..].iter().all(|replied| !replied));
    assert!(replies[..1000].iter().filter(|&&replied| replied).count() > 500);
    assert!(replies[990..1000].contains(&true));
    row("request-rate", 4002, &[1], None);
    wire.check("limits");
}
