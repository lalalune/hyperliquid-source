#![cfg(target_os = "linux")]
//! Validators vote on the last height of the chain (`VoteGlobalAction`, choice
//! `G`), and nodes stop there as #115 does: RE-012-i11360-scheduled-freeze.
//! The signatures are fixed bytes that recover to some address. No key signs an
//! action. Takes about 30 s.

use std::io::Write;
use std::net::TcpListener;
use std::num::NonZeroU64;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};
use std::{fs, io::BufRead, io::BufReader};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::nested::global::GlobalVote;
use action_wire::user::{ContainerMode, SignedAction};
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::l1_validators::{Profile, ValidatorStore};
use net_utils::FramedTcpStream;
use net_utils::gossip::BroadcastGroup;
use node115_client_block_success::Client;
use node115_consensus::verification_primitives;
use node115_replay_wire_encoder::encode_replay_block;
use node115_staking::snapshot_publication::{Member, Moment};

mod node_processes;
use node_processes::{Dir, Node, answer_dial_back, cluster, dial, exchange, frame, genesis, greeting, ip, read_frame};

const CASES: &str = include_str!("../../../research/work-items/RE-012-i11360-scheduled-freeze/votes.tsv");
/// 2025-01-01T00:00:00Z.
const NOW: u64 = 1_735_689_600_000;
const APPLIED: ActionResult = ActionResult::Applied;

fn freeze_at(height: u64) -> Vec<u8> {
    GlobalVote::G(height).encode(ContainerMode::Map).unwrap()
}

fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce, expires_after: None }
}

fn signer(action: &[u8], nonce: u64) -> Address {
    let curve = &verification_primitives().curve;
    signed(action, nonce).recover_named_signer(ChainSelector::Testnet, curve).unwrap()
}

/// Keys 1, 2 and 3 with these signers have 40, 30 and 30 of 100.
fn voters(engine: &mut NodeEngine, signers: [Address; 3]) {
    let member = |(n, stake): (usize, u64)| {
        let key = n as u8 + 1;
        let other = Profile { cold: [key; 20], stakes: [([0xd0; 20], stake)].into() };
        ([key; 32], Member { signer: signers[n], other })
    };
    let active = [40, 30, 30].into_iter().enumerate().map(member).collect();
    let mut validators = engine.l1_validators_mut();
    let store = validators.store.get_or_insert_with(|| ValidatorStore {
        history: Default::default(),
        active: Default::default(),
        moment: Moment { packed_date: 0, seconds: 0, nanos: 0 },
        period: NonZeroU64::new(86_400).unwrap(),
        selected_epoch: 0,
        next_epoch: 1,
    });
    store.active = active;
    let selected = store.selected_epoch;
    if let Some(snapshot) = store.history.get_mut(&selected) {
        snapshot.members = store.active.clone();
    }
}

/// One block in which keys 1, 2 and 3 vote for these heights.
fn vote(engine: &mut NodeEngine, heights: &[u64]) -> Result<Vec<ActionResult>, String> {
    let height = engine.latest_height() + 1;
    let votes: Vec<_> =
        heights.iter().enumerate().map(|(n, &h)| (freeze_at(h), NOW + 10 * height + n as u64)).collect();
    if engine.l1_validators().store.is_some() {
        let who = |n: usize| votes.get(n).map_or([n as u8 + 1; 20], |(action, nonce)| signer(action, *nonce));
        voters(engine, [who(0), who(1), who(2)]);
    }
    let actions: Vec<_> = votes.iter().map(|(action, nonce)| signed(action, *nonce)).collect();
    let tx_payload = encode_payload(NOW, &actions).unwrap();
    let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).map_err(|e| e.to_string())?;
    Ok(engine.last_action_results().to_vec())
}

fn restart(dir: &Dir, engine: NodeEngine) -> NodeEngine {
    let (root, freeze) = (engine.abci_state_root(), engine.freeze_height());
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let engine = dir.open();
    assert_eq!((engine.abci_state_root(), engine.freeze_height()), (root, freeze));
    engine
}

#[test]
fn validators_schedule_the_last_height() {
    let dir = Dir::new("freeze-votes");
    let mut engine = dir.open();
    let refused = vote(&mut engine, &[5]).unwrap_err();
    assert_eq!(refused, "block refused: action 0: VoteGlobalAction is not implemented");
    engine.begin_block_guard_mut().bucket_millis = 1_000;
    voters(&mut engine, [[1; 20]; 3]);

    // Key 1 has 40 of 100. Its vote is stored, and part of the state root.
    let before = engine.abci_state_root();
    assert_eq!(vote(&mut engine, &[7]).unwrap(), [APPLIED]);
    assert_eq!(engine.freeze_height(), None);
    assert_ne!(engine.abci_state_root(), before);
    let mut engine = restart(&dir, engine);
    // A vote for another height does not withdraw the first one, so keys 1 and 2
    // have 70, more than two thirds. The third vote opens a new round.
    assert_eq!(vote(&mut engine, &[9, 7, 9]).unwrap(), [APPLIED; 3]);
    assert_eq!(engine.freeze_height(), Some(7));
    let mut engine = restart(&dir, engine);
    // The same height again, then a passed one. The vote that decides is refused.
    let refused = ActionResult::Rejected;
    assert_eq!(vote(&mut engine, &[7, 7]).unwrap(), [APPLIED, refused(0x77)]);
    assert_eq!(vote(&mut engine, &[3, 3]).unwrap(), [APPLIED, refused(0x76)]);
    // This block has height 5, and may itself become the last one.
    assert_eq!(vote(&mut engine, &[5, 5]).unwrap(), [APPLIED, APPLIED]);
    assert_eq!((engine.freeze_height(), engine.is_frozen()), (Some(5), true));
    let mut engine = restart(&dir, engine);
    assert!(engine.is_frozen());
    let error = vote(&mut engine, &[]).unwrap_err();
    assert_eq!(error, "ABCI apply_block precondition failed: StateFrozen { height: 5 }");
}

/// The rows of the three #115 dispatchers, decided by a vote.
#[test]
fn a_decided_vote_does_what_the_three_dispatchers_do() {
    let parse = |text: &str| (text != "-").then(|| text.parse::<u64>().unwrap());
    for row in CASES.lines().skip(1) {
        let c: Vec<_> = row.split('\t').collect();
        let (mut scheduled, height, new) = (parse(c[0]), parse(c[1]).unwrap(), parse(c[2]).unwrap());
        let result = exchange::global_actions::schedule_freeze(&mut scheduled, height, new);
        let status = result.map_or_else(|error| error.status().unwrap(), |()| 0x1a2);
        assert_eq!((format!("{status:#x}").as_str(), scheduled), (c[3], parse(c[5])), "{row}");
    }
}

/// `hl-node` with the lines of both outputs.
struct Running {
    child: Child,
    lines: Receiver<String>,
}

impl Running {
    fn start(dir: &Dir, node: u8, peer: u8) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
        command
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(["--chain", "Testnet", "run-non-validator", "--data-dir", "data"])
            .args(["--http-bind", "127.0.0.1:0"])
            .args(["--loopback-listen", &ip(node).to_string()])
            .args(["--loopback-peers", &ip(peer).to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let (send, lines) = channel();
        let out: [Box<dyn std::io::Read + Send>; 2] =
            [Box::new(child.stdout.take().unwrap()), Box::new(child.stderr.take().unwrap())];
        for stream in out {
            let send = send.clone();
            thread::spawn(move || {
                BufReader::new(stream).lines().map_while(Result::ok).try_for_each(|line| send.send(line))
            });
        }
        Self { child, lines }
    }

    /// The lines up to one with `text`.
    fn until(&self, text: &str) -> Vec<String> {
        let mut seen = Vec::new();
        loop {
            let Ok(line) = self.lines.recv_timeout(Duration::from_secs(60)) else {
                panic!("{text:?} not printed; output:\n{}", seen.join("\n"));
            };
            seen.push(line);
            if seen.last().unwrap().contains(text) {
                return seen;
            }
        }
    }

    /// The process ends with status 1, 20 s after the warning about its thread.
    fn ends(mut self, error: &str) {
        self.until(error);
        self.until("WARN thread_spawn_forever crashing process name=node handle client blocks:");
        let warned = Instant::now();
        assert_eq!(self.child.wait().unwrap().code(), Some(1));
        assert!((19..25).contains(&warned.elapsed().as_secs()));
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Accept the stream of a node, and send it these blocks.
fn serve(listener: &TcpListener, clients: &[Client]) -> FramedTcpStream {
    let (mut stream, _) = listener.accept().unwrap();
    assert_eq!(read_frame(&mut stream), frame(&greeting(false, BroadcastGroup::Default)));
    stream.write_all(&frame(&[3])).unwrap();
    let mut stream = FramedTcpStream::new(stream, 1 << 20, 1 << 20).unwrap();
    send(&mut stream, clients);
    stream
}

fn send(stream: &mut FramedTcpStream, clients: &[Client]) {
    for client in clients {
        let body = encode_replay_block(&client.block, Some(&client.attachments)).unwrap();
        stream.send_bytes(&body, None, None).unwrap();
    }
}

fn chain_of(label: &str, freeze: u64) -> (Dir, Vec<Client>) {
    let cluster = cluster();
    let dir = genesis(label, &cluster);
    let votes: Vec<_> = (0..2).map(|n| (freeze_at(freeze), NOW + n)).collect();
    let mut engine = dir.open();
    engine.begin_block_guard_mut().bucket_millis = 1_000;
    voters(&mut engine, [signer(&votes[0].0, votes[0].1), signer(&votes[1].0, votes[1].1), [3; 20]]);
    engine.persist_checkpoint().unwrap();
    let actions: Vec<_> = votes.iter().map(|(action, nonce)| signed(action, *nonce)).collect();
    let first = encode_payload(NOW, &actions).unwrap();
    // Each block has its own commit proof.
    let (mut clients, mut qc) = (Vec::new(), cluster.genesis_qc());
    for payload in [vec![first], vec![], vec![], vec![], vec![]] {
        let (block, next) = cluster.build_qc_chain(qc, vec![payload], &[0, 1, 2]);
        clients.extend(block);
        qc = next;
    }
    (dir, clients)
}

/// The height and the scheduled freeze in the file for the supervisor.
fn visor_state(dir: &Dir) -> [Option<u64>; 2] {
    let text = fs::read(dir.0.join("data/hyperliquid_data/visor_abci_state.json")).unwrap();
    let state: serde_json::Value = serde_json::from_slice(&text).unwrap();
    ["height", "scheduled_freeze_height"].map(|key| state[key].as_u64())
}

fn freeze_file(dir: &Dir) -> Option<String> {
    fs::read_to_string(dir.0.join("data/hyperliquid_data/freeze_abci_height")).ok()
}

#[test]
fn a_process_stops_at_the_height_that_the_validators_chose() {
    let (dir, clients) = chain_of("freeze", 3);
    let listener = TcpListener::bind((ip(62), 4001)).unwrap();
    let mut node = Running::start(&dir, 61, 62);
    let mut stream = serve(&listener, &[]);
    // A peer of the node gets what the node relays.
    answer_dial_back(63);
    let mut downstream = dial(Some(63), 61, 4001);
    assert_eq!(exchange(&mut downstream, &greeting(false, BroadcastGroup::Default)), Some(frame(&[3])));
    send(&mut stream, &clients[..1]);
    node.until("synced to height=1 ");
    assert_eq!(freeze_file(&dir), None);
    assert_eq!(visor_state(&dir), [Some(1), Some(3)]);
    send(&mut stream, &clients[1..]);
    node.until("synced to height=3 ");
    node.until("frozen at height=3: no more blocks are applied");
    assert_eq!(freeze_file(&dir).as_deref(), Some("3"));
    assert_eq!(visor_state(&dir), [Some(3), Some(3)]);
    // Blocks 4 and 5 are neither relayed nor applied, and the process goes on.
    for _ in 1..=3 {
        read_frame(&mut downstream);
    }
    downstream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    assert!(downstream.peek(&mut [0]).is_err());
    let mut rpc = dial(Some(63), 61, 4002);
    assert!(exchange(&mut rpc, &[2]).is_some());
    assert!(node.child.try_wait().unwrap().is_none());
    assert!(node.lines.try_recv().is_err());
    drop((node, stream));
    let engine = dir.open();
    assert_eq!((engine.latest_height(), engine.freeze_height(), engine.is_frozen()), (3, Some(3), true));
    drop(engine);

    // A new process does not wait. The next block ends it.
    let node = Running::start(&dir, 61, 62);
    let _stream = serve(&listener, &clients[3..4]);
    node.ends("cannot apply a block of the live stream: engine execution failed: ABCI apply_block precondition failed: StateFrozen { height: 3 }");
}

/// The checkpoint, and the file with the height, are written by the thread that
/// applies blocks. A failure of either ends the node.
#[test]
fn a_file_that_cannot_be_written_ends_the_process() {
    let block = |path: &Path| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"").unwrap();
    };
    let nodes: Vec<_> = [
        ("freeze-file", 64, "cannot store the checkpoint: cannot write "),
        ("freeze-checkpoint", 66, "cannot store the checkpoint: "),
    ]
    .into_iter()
    .map(|(label, node, error)| {
        let (dir, clients) = chain_of(label, 1);
        let listener = TcpListener::bind((ip(node + 1), 4001)).unwrap();
        let running = Running::start(&dir, node, node + 1);
        running.until("serving: bind=");
        if label == "freeze-file" {
            // `mv` puts the file into the directory that it finds there.
            let path = dir.0.join("data/hyperliquid_data/freeze_abci_height");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink("/proc", path).unwrap();
        } else {
            // Left by nobody: it cannot be removed as a directory.
            block(&checkpoints(&dir).join(".staging-1"));
        }
        let stream = serve(&listener, &clients[..1]);
        (dir, stream, thread::spawn(move || running.ends(error)))
    })
    .collect();
    for (_dir, _stream, ended) in nodes {
        ended.join().unwrap();
    }
}

/// A block from an answer to `ClientBlocks` goes through the same queue in #115.
/// The state of this node has no validators for the vote in it.
#[test]
fn a_requested_block_that_cannot_be_applied_ends_the_process() {
    let (seed, clients) = chain_of("freeze-seed", 5);
    let mut engine = seed.open();
    engine.apply_verified_clients(clients[..1].to_vec(), &cluster().execution()).unwrap();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let _seed = Node::start(&seed, Some(68), &[]);
    let dir = genesis("freeze-request", &cluster());
    Running::start(&dir, 69, 68).ends(
        "error: cannot apply a requested block: engine execution failed: block refused: action 0: VoteGlobalAction is not implemented",
    );
}

fn checkpoints(dir: &Dir) -> std::path::PathBuf {
    let home = node115_db::db_home::DbHome::new(&dir.0.join("data")).unwrap();
    home.checkpoint_subdir()
}
