//! `hl-node` processes with validators that sign blocks, and the sockets of a
//! peer that is not one. Each test binary uses a part of it.
#![allow(dead_code)]

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use bincode_fork::{encode_to_vec, standard};
use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use hl_node::http_server::http_get;
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
use net_utils::{FramedTcpStream, GossipRpcRequest, GossipRpcResponse};
use node115_client_block_success::{Client, QuorumCertificate};
use node115_staking::delegation::ActiveValidatorStake;
use node115_staking::jailing::JailingTime;
use node115_staking::snapshot::history::HistoryRows;
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};

#[path = "../qc_cluster/mod.rs"]
pub mod qc_cluster;
use qc_cluster::TestCluster;

/// The keys whose profiles #115 reads on Testnet (`0x46f3fc0`). Without them it
/// adds four voters of its own, and nobody else reaches a quorum.
pub const OWNERS: [[u8; 20]; 4] = [
    *b"\x17\x20\x54\xcf\xc0\x1b\x32\xef\xfe\x0b\xf6\xaf\x7a\x15\xb3\x6e\x1a\xd7\x30\xb3",
    *b"\x3c\x83\xa5\xca\xe3\x2a\x05\xe8\x8c\xa6\xa0\x35\x0e\xdb\x54\x01\x94\x85\x1a\x76",
    *b"\x4d\xbf\x39\x4d\xa4\xb3\x48\xb8\x8e\x80\x90\xd2\x20\x51\xaf\x83\xe4\xcb\xae\xf4",
    *b"\x94\x6b\xf3\x13\x5c\x7d\x15\xe4\x46\x2b\x51\x0f\x74\xb6\xe3\x04\xaa\xbb\x5b\x21",
];

/// Every test process and node gets its own address.
pub fn ip(node: u8) -> Ipv4Addr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    Ipv4Addr::new(127, high | 0x80, low, node)
}

pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-records-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    pub fn open(&self) -> NodeEngine {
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
pub fn cluster() -> TestCluster {
    let stakes = [(0x11, 250), (0x22, 250), (0x33, 250), (0x44, 250)];
    let mut cluster = TestCluster::with_stakes(&stakes, [1, 0], 0.001);
    cluster.extra_members = cluster.validators.iter().map(|v| v.address).collect();
    cluster
}

/// A node directory whose state has the validators of `cluster`.
pub fn genesis(label: &str, cluster: &TestCluster) -> Dir {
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
pub fn extend(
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

pub struct Node {
    child: Child,
    lines: Receiver<String>,
    http: SocketAddr,
}

impl Node {
    pub fn start(dir: &Dir, listen: Option<u8>, peers: &[u8]) -> Self {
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

    pub fn wait_for(&self, text: &str) -> String {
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

    pub fn health(&self) -> String {
        http_get(self.http, "/health").unwrap().body
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The address of the dialer, and what each side of one connection sent.
pub type Exchange = (IpAddr, Vec<u8>, Vec<u8>);

/// Pass the ports 3999 and 4002 of `node` on to `target`, and keep the bytes of
/// 4002. `alter` may change what the target sends.
pub fn proxy(node: u8, target: u8, alter: fn(&mut Vec<u8>)) -> Arc<Mutex<Vec<Exchange>>> {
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
                    let from = client.peer_addr().unwrap().ip();
                    kept.lock().unwrap().push((from, request, reply.clone()));
                }
                let _ = client.write_all(&reply);
            }
        });
    }
    kept
}

pub fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut frame = vec![0; 5];
    stream.read_exact(&mut frame).unwrap();
    let size = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    frame.resize(5 + size, 0);
    stream.read_exact(&mut frame[5..]).unwrap();
    frame
}

pub fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.push(0);
    out.extend(body);
    out
}

/// Dial from the address of `source`, or from 127.0.0.1.
pub fn dial(source: Option<u8>, server: u8, port: u16) -> TcpStream {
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
pub fn exchange(stream: &mut TcpStream, message: &[u8]) -> Option<Vec<u8>> {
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

pub fn greeting(send_abci: bool, broadcast_group: BroadcastGroup) -> Vec<u8> {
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
pub fn answer_dial_back(node: u8) {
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
pub struct Wire(pub String);

impl Wire {
    pub fn row(&mut self, name: &str, port: u16, sender: &str, frame: &[u8]) {
        write!(self.0, "{name}\t{port}\t{sender}\t").unwrap();
        frame
            .iter()
            .for_each(|byte| write!(self.0, "{byte:02x}").unwrap());
        self.0.push('\n');
    }

    /// The rows must be those of `wire` with the same `group`.
    pub fn check(self, wire: &str, group: &str) {
        if let Some(path) = std::env::var_os("HL_WIRE_OUT") {
            fs::write(Path::new(&path).join(format!("{group}.tsv")), self.0).unwrap();
            return;
        }
        let prefix = format!("{group}/");
        let expected: Vec<_> = wire
            .lines()
            .filter(|line| line.starts_with(&prefix))
            .collect();
        assert_eq!(self.0.lines().collect::<Vec<_>>(), expected);
    }
}
