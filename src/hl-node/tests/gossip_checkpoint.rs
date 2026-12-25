//! Exercise the reconstructed listener, receiver and storage discovery together.
//! All destructive operations are confined to this test's synthetic height.
use bincode_fork::ByteVec;
use net_utils::{
    AbciStreamGreeting, EvmKvsMsg, FramedTcpStream, GreetingHash, TcpListener,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use node_runtime::{
    CachedGossipState, EvmCheckpointHome, EvmCheckpointStore, EvmKvsSource, GossipListener,
    GossipNext, GossipSnapshot, NodeError, StateQuorum, StateVote,
};
use node115_db::{
    db_home::DbHome,
    rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore},
};
use node115_rocksdb_checkpoint::NativeShardKvStore;
use std::{
    fs,
    net::{Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn check_vote(vote: &StateVote, expected: &[u8; 32]) {
    use node115_abci::blake3::{blake3_hash, format_hex_0x};
    assert_eq!((vote.height, &vote.l1_hash), (37, expected));
    let mut pair = vec![0x92, 37, 0xd9, 66];
    pair.extend(format_hex_0x(expected));
    assert_eq!(vote.message, blake3_hash(&pair));
}

struct Fixture {
    home: DbHome,
    directory: PathBuf,
    compacted: bool,
}

impl Fixture {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Concurrent checkpoint readers can start on the same clock tick.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("gossip-{}-{nanos}-{id}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let home = DbHome::new(&root).unwrap();
        let directory = home.checkpoint_dir_for_height(37);
        Self {
            home,
            directory,
            compacted: false,
        }
    }
    fn marker(&self) -> PathBuf {
        RocksDbShard::EvmState.checkpoint_complete_marker_path(&self.directory)
    }
    fn receiver(&self) -> EvmCheckpointHome {
        EvmCheckpointHome(self.home.root().to_str().unwrap().to_owned())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.home.root());
    }
}

impl EvmCheckpointStore for Fixture {
    type Database = NativeShardKvStore;
    fn is_dir(&mut self, path: &str) -> bool {
        assert_eq!(Path::new(path), self.directory);
        self.directory.is_dir()
    }
    fn remove_dir(&mut self, path: &str) -> Result<(), String> {
        assert_eq!(Path::new(path), self.directory);
        fs::remove_dir_all(&self.directory).unwrap();
        Ok(())
    }
    fn open_evm(&mut self, path: &str) -> Result<Self::Database, String> {
        assert_eq!(Path::new(path), self.directory.join("EvmState"));
        assert!(!self.directory.exists());
        fs::create_dir_all(&self.directory).map_err(|e| e.to_string())?;
        NativeShardKvStore::open(&self.directory, RocksDbShard::EvmState)
            .map_err(|e| e.to_string())
    }
    fn submit(
        &mut self,
        db: &mut Self::Database,
        batch: Vec<(ByteVec, ByteVec)>,
    ) -> Result<(), String> {
        assert!(self.home.find_checkpoint_at(37).is_none());
        let ops = batch
            .into_iter()
            .map(|(k, v)| DbWriteBatchOp::Put {
                cf: "default".into(),
                key: k.0,
                value: v.0,
            })
            .collect::<Vec<_>>();
        db.write_batch(&ops).map_err(|e| e.to_string())
    }
    fn compact_all(&mut self, _: &mut Self::Database) {
        // The fixture persists each batch directly and has no native compactor.
        assert!(!self.compacted);
        assert!(!self.marker().exists());
        self.compacted = true;
    }
    fn is_file(&mut self, path: &str) -> bool {
        assert!(self.compacted);
        assert_eq!(Path::new(path), self.marker());
        self.marker().is_file()
    }
    fn write_empty_marker(&mut self, path: &str) -> Result<(), String> {
        assert!(self.compacted);
        assert_eq!(Path::new(path), self.marker());
        fs::write(self.marker(), b"").map_err(|e| e.to_string())
    }
}

fn sockets() -> (FramedTcpStream, FramedTcpStream) {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let wire = TcpStream::connect(socket.local_addr().unwrap()).unwrap();
    wire.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let client = FramedTcpStream::new(wire, 4096, 4096).unwrap();
    let (server, _) = socket.accept().unwrap();
    (server, client)
}

#[test]
fn same_connection_snapshot_replaces_existing_height_and_is_discoverable() {
    let mut storage = Fixture::new();
    fs::create_dir_all(&storage.directory).unwrap();
    fs::write(storage.directory.join("CHECKPOINT_COMPLETE"), b"old").unwrap();
    assert!(storage.home.find_checkpoint_at(37).is_some());

    let (mut server, mut client) = sockets();
    let state_bytes = vec![0, 255, 2, 3, 1];
    let abci_digest = [0xa3; 32];
    let l1_hash = node115_abci::abci_hash::compute_linked_l1_digest(&state_bytes, &abci_digest);
    let blob = ByteVec(state_bytes.clone());
    let sender = std::thread::spawn(move || {
        let mut listener = GossipListener::WithoutRegistry;
        let state = CachedGossipState {
            source: EvmKvsSource {
                directory: "fixture".into(),
                word: 37,
            },
            greeting: AbciStreamGreeting::Kind0 {
                blob,
                height: 37,
                hash: Box::new(GreetingHash::Signatures {
                    first: l1_hash,
                    left: vec![],
                    right: vec![],
                    last: abci_digest,
                }),
            }
            .into(),
        };
        let session = listener
            .serve_gossip_greeting(
                &mut server,
                |_| true,
                || GossipSnapshot::from_client_block(Some(&state)),
                || panic!(),
                Instant::now(),
            )
            .unwrap()
            .unwrap();
        let sent = listener
            .finish_gossip_snapshot(
                &mut server,
                session,
                |path| {
                    assert_eq!(path, "fixture/EvmState");
                    Ok(|start: Option<&[u8]>| {
                        let rows = [(vec![], vec![1]), (vec![0xff], vec![2, 3])];
                        rows.into_iter()
                            .filter(|(k, _)| start.is_none_or(|s| k.as_slice() >= s))
                            .map(|(k, v)| Ok((ByteVec(k), ByteVec(v))))
                            .collect::<Vec<_>>()
                    })
                },
                |_| panic!(),
            )
            .unwrap();
        assert_eq!(sent.next, GossipNext::Stream);
        server.send_bytes(&[42], None, None).unwrap();
    });
    let mut calls = vec![];
    let result = storage
        .receiver()
        .request_state(
            &mut client,
            BroadcastGroup::SplitClientBlocks,
            |vote, evidence| {
                check_vote(vote, &l1_hash);
                calls.push(match evidence {
                    StateQuorum::Left([]) => "left",
                    StateQuorum::Right([]) => "right",
                    _ => panic!(),
                });
                true
            },
            &mut storage,
        )
        .unwrap();
    sender.join().unwrap();
    assert_eq!(calls, ["left", "right"]);
    assert_eq!(result.height, 37);
    assert_eq!(result.l1_hash, l1_hash);
    assert_eq!(result.abci_digest, abci_digest);
    assert_eq!(result.serialized_state.0, state_bytes);
    assert_eq!(result.evm_bytes, 68);
    assert_eq!(client.recv_bytes(None, None).unwrap(), [42]);
    assert!(!storage.directory.join("CHECKPOINT_COMPLETE").exists());
    assert_eq!(fs::read(storage.marker()).unwrap(), b"");
    let found = storage.home.find_checkpoint_at(37).unwrap();
    assert_eq!(found.path, storage.directory);
    let db = NativeShardKvStore::open(&found.path, RocksDbShard::EvmState).unwrap();
    assert_eq!(db.get("default", b"").unwrap(), Some(vec![1]));
    assert_eq!(db.get("default", &[255]).unwrap(), Some(vec![2, 3]));
}

#[test]
fn rejected_second_page_removes_only_its_incomplete_height() {
    let mut storage = Fixture::new();
    let prior = storage.home.checkpoint_dir_for_height(36);
    fs::create_dir_all(&prior).unwrap();
    fs::write(prior.join("CHECKPOINT_COMPLETE"), b"prior").unwrap();
    let (mut server, mut client) = sockets();
    server
        .send_bincode(EvmKvsMsg::Batch(vec![(ByteVec(vec![0]), ByteVec(vec![1]))]))
        .unwrap();
    server.send_bincode(EvmKvsMsg::Batch(vec![])).unwrap();
    server.send_bincode(EvmKvsMsg::Done).unwrap();
    assert_eq!(
        storage.receiver().receive(37, &mut client, &mut storage),
        Err(NodeError::EvmKvsRead("empty kv batch".into()))
    );
    assert_eq!(client.recv_bytes(None, None).unwrap(), [1]);
    assert!(!storage.compacted && !storage.directory.exists());
    assert_eq!(storage.home.discover_checkpoints().unwrap().len(), 1);
    assert_eq!(storage.home.find_checkpoint_at(36).unwrap().path, prior);
    assert_eq!(
        fs::read(prior.join("CHECKPOINT_COMPLETE")).unwrap(),
        b"prior"
    );
}

#[test]
fn unlisted_public_signer_does_not_admit_a_checkpoint() {
    use net_utils::WireSignature;
    use node_runtime::state_signature_quorum;
    use node115_consensus::signing::verification_primitives;

    let mut storage = Fixture::new();
    let (mut server, mut client) = sockets();
    let blob = vec![0x91, 37];
    let last = [9; 32];
    let first = node115_abci::abci_hash::compute_linked_l1_digest(&blob, &last);
    let curve = verification_primitives().curve;
    let mut public = [0; 65];
    public[0] = 1;
    public[32] = 1;
    let message = node115_abci::blake3::compute_vote_digest(37, &first);
    assert!(action_wire::recover::recover_address(&curve, &public, &message).is_ok());
    let sig = WireSignature::from_bytes(public);
    let invalid = WireSignature::from_bytes([0; 65]);
    server
        .send_bincode(AbciStreamGreeting::Kind0 {
            blob: ByteVec(blob),
            height: 37,
            hash: Box::new(GreetingHash::Signatures {
                first,
                left: vec![sig, invalid, sig, sig],
                right: vec![sig],
                last,
            }),
        })
        .unwrap();
    server.send_bincode(EvmKvsMsg::Done).unwrap();
    let result = storage.receiver().request_state(
        &mut client,
        BroadcastGroup::Default,
        state_signature_quorum(Chain::Mainnet, &curve),
        &mut storage,
    );
    assert_eq!(result, Err(NodeError::L1HashNoQuorum));
    assert!(!storage.directory.exists());
    assert_eq!(client.recv_bytes(None, None).unwrap(), [1]);
}

#[test]
fn map_quorum_precedes_the_first_checkpoint_page() {
    use net_utils::WireSignature;
    use node_runtime::{GossipArtifacts, StateMapPolicy};
    use node115_consensus::signing::verification_primitives;

    // Public rows from the #115 Sandbox first-list builder. The two right
    // keys deliberately share a signer. The last row replaces key 3.
    let first_list = [
        [
            0xe5, 0x37, 0x7a, 0x54, 0x0f, 0x41, 0x2e, 0x50, 0xe3, 0x95, 0x33, 0x74, 0xe0, 0x7a,
            0xb8, 0x67, 0x71, 0x38, 0x92, 0x4f,
        ],
        [
            0xe8, 0xea, 0x5e, 0xa7, 0x85, 0x61, 0x9f, 0x4d, 0x20, 0xb3, 0x4b, 0x34, 0xca, 0x1d,
            0x5c, 0x5f, 0x68, 0xfe, 0x60, 0xa3,
        ],
    ];
    let signers = [([3; 20], [5; 20]), ([4; 20], [5; 20])].into();
    let curve = verification_primitives().curve;
    let sig = |id| WireSignature::from_bytes([id; 65]);
    let blob = vec![0x91, 37];
    let last = [9; 32];
    let first = compute_linked_l1_digest(&blob, &last);
    for (fraction, replacement, real_curve, admitted) in [
        (0.0, 5, true, false),
        (0.5, 0, false, false),
        (0.5, 5, false, true),
    ] {
        let mut storage = Fixture::new();
        let (mut server, mut client) = sockets();
        server
            .send_bincode(AbciStreamGreeting::Kind0 {
                blob: ByteVec(blob.clone()),
                height: 37,
                hash: Box::new(GreetingHash::Maps {
                    first,
                    last,
                    left: vec![([2; 20], sig(2)), ([1; 20], sig(1))],
                    right: vec![
                        ([3; 20], sig(5)),
                        ([4; 20], sig(5)),
                        ([3; 20], sig(replacement)),
                    ],
                }),
            })
            .unwrap();
        server.send_bincode(EvmKvsMsg::Done).unwrap();
        server.send_bytes(&[33], None, None).unwrap();
        let policy = StateMapPolicy {
            signers: &signers,
            fraction,
        };
        let artifacts = GossipArtifacts::load(Chain::Sandbox, |_| unreachable!()).unwrap();
        let verify = artifacts.state_quorum(&curve);
        let result = storage.receiver().request_state(
            &mut client,
            BroadcastGroup::Default,
            |vote, evidence| {
                check_vote(vote, &first);
                if real_curve {
                    return verify(vote, evidence);
                }
                evidence.check(Chain::Sandbox, policy, |s| match s.to_bytes()[0] {
                    1 => Some(first_list[0]),
                    2 => Some(first_list[1]),
                    5 => Some([5; 20]),
                    0 => None,
                    _ => panic!(),
                })
            },
            &mut storage,
        );
        assert_eq!(storage.marker().exists(), admitted);
        if admitted {
            assert_eq!(result.unwrap().height, 37);
            assert_eq!(client.recv_bytes(None, None).unwrap(), [33]);
        } else {
            assert_eq!(result, Err(NodeError::L1HashNoQuorum));
            assert!(!storage.directory.exists());
            assert_eq!(client.recv_bytes(None, None).unwrap(), [1]);
        }
    }
}

#[test]
fn rejected_state_never_replaces_a_published_checkpoint_or_reads_its_pages() {
    let mut storage = Fixture::new();
    fs::create_dir_all(&storage.directory).unwrap();
    fs::write(storage.marker(), b"prior").unwrap();
    let blob = vec![99; 1700];
    let last = [7; 32];
    let first = node115_abci::abci_hash::compute_linked_l1_digest(&blob, &last);
    let mut altered = blob.clone();
    altered[1024] ^= 1;
    let computed = node115_abci::abci_hash::compute_linked_l1_digest(&altered, &last);
    for (bad_hash, accept, expected) in [
        (false, false, NodeError::L1HashNoQuorum),
        (true, false, NodeError::L1HashNoQuorum),
        (
            true,
            true,
            NodeError::L1HashMismatch {
                computed,
                quorum: first,
            },
        ),
    ] {
        let (mut server, mut client) = sockets();
        let mut tampered = blob.clone();
        if bad_hash {
            tampered[1024] ^= 1;
        }
        server
            .send_bincode(AbciStreamGreeting::Kind0 {
                blob: ByteVec(tampered),
                height: 37,
                hash: Box::new(GreetingHash::Maps {
                    first,
                    left: vec![],
                    right: vec![],
                    last,
                }),
            })
            .unwrap();
        server.send_bincode(EvmKvsMsg::Done).unwrap();
        let mut calls = 0;
        let result = storage.receiver().request_state(
            &mut client,
            BroadcastGroup::Default,
            |vote, evidence| {
                check_vote(vote, &first);
                assert!(matches!(
                    evidence,
                    StateQuorum::Maps {
                        left: [],
                        right: []
                    }
                ));
                calls += 1;
                accept
            },
            &mut storage,
        );
        assert_eq!(result, Err(expected));
        assert_eq!(calls, 1);
        assert_eq!(
            server.recv_bincode::<TcpGreeting>(Some(1000)).unwrap(),
            TcpGreeting {
                id: TcpId::Live,
                broadcast_group: BroadcastGroup::Default,
                send_abci: true
            }
        );
        assert_eq!(client.recv_bytes(None, None).unwrap(), [1]);
        assert!(!storage.compacted);
        assert_eq!(fs::read(storage.marker()).unwrap(), b"prior");
        assert!(storage.home.find_checkpoint_at(37).is_some());
    }
}

use node_runtime::{Chain, GossipStateRestore};
use node115_abci::abci_hash::{
    ReductionNode, ReductionRow, compute_linked_l1_digest, compute_reduction_node_root,
};

struct Restore {
    directory: PathBuf,
    events: String,
    chain: Chain,
}

fn capture(value: u8) -> ReductionNode {
    ReductionNode::Nested(vec![ReductionRow {
        index: 58,
        value: ReductionNode::Leaf([value; 32]),
    }])
}

impl GossipStateRestore for Restore {
    type Decoded = u8;
    type State = (u64, u8);

    // The test decoder handles only the fixture's two-element MessagePack array.
    fn decode(bytes: &[u8]) -> Option<(u64, u8)> {
        match bytes {
            [0x92, h, v] => Some((u64::from(*h), *v)),
            _ => None,
        }
    }

    fn build(
        &mut self,
        decoded: u8,
        home: &EvmCheckpointHome,
        height: u64,
    ) -> (Chain, Self::State) {
        self.events.push('B');
        assert_eq!(Path::new(&home.directory(height)), self.directory);
        assert!(
            RocksDbShard::EvmState
                .checkpoint_complete_marker_path(&self.directory)
                .is_file()
        );
        let db = NativeShardKvStore::open(&self.directory, RocksDbShard::EvmState).unwrap();
        assert_eq!(db.get("default", b"state").unwrap(), Some(vec![decoded]));
        (self.chain, (height, decoded))
    }

    fn capture(&mut self, state: &Self::State) -> ReductionNode {
        self.events.push('C');
        capture(state.1)
    }
}

#[test]
fn restore_checks_decoding_height_chain_and_root_after_marker_creation() {
    let computed = compute_reduction_node_root(&capture(12)).unwrap();
    let mut wrong = computed;
    wrong[31] ^= 1;
    let cases = [
        (
            vec![0xc0],
            Chain::Testnet,
            wrong,
            "",
            Some(NodeError::AbciStateDeserialize(String::new())),
        ),
        (
            vec![0x92, 36, 12],
            Chain::Testnet,
            wrong,
            "",
            Some(NodeError::L1HashHeightMismatch {
                expected: 37,
                found: 36,
            }),
        ),
        (
            vec![0x92, 37, 12],
            Chain::Testnet,
            wrong,
            "B",
            Some(NodeError::Chain),
        ),
        (
            vec![0x92, 37, 12],
            Chain::Local,
            wrong,
            "BC",
            Some(NodeError::AbciDigestMismatch {
                computed,
                quorum: wrong,
            }),
        ),
        (vec![0x92, 37, 12], Chain::Local, computed, "BC", None),
    ];
    for (blob, chain, last, events, error) in cases {
        let mut storage = Fixture::new();
        let prior = storage.home.checkpoint_dir_for_height(36);
        fs::create_dir_all(&prior).unwrap();
        fs::write(prior.join("CHECKPOINT_COMPLETE"), b"prior").unwrap();
        let mut restore = Restore {
            directory: storage.directory.clone(),
            events: String::new(),
            chain,
        };
        let (mut server, mut client) = sockets();
        let first = compute_linked_l1_digest(&blob, &last);
        let hash = Box::new(GreetingHash::Maps {
            first,
            left: vec![],
            right: vec![],
            last,
        });
        server
            .send_bincode(AbciStreamGreeting::Kind0 {
                blob: ByteVec(blob.clone()),
                height: 37,
                hash: hash.clone(),
            })
            .unwrap();
        server
            .send_bincode(EvmKvsMsg::Batch(vec![(
                ByteVec(b"state".to_vec()),
                ByteVec(vec![12]),
            )]))
            .unwrap();
        server.send_bincode(EvmKvsMsg::Done).unwrap();
        server.send_bytes(&[33], None, None).unwrap();
        let result = storage.receiver().restore_state(
            &mut client,
            BroadcastGroup::Default,
            Chain::Local,
            |vote, q| {
                check_vote(vote, &first);
                assert!(matches!(q, StateQuorum::Maps { .. }));
                true
            },
            &mut storage,
            &mut restore,
        );
        assert!(storage.compacted);
        assert_eq!(restore.events, events);
        assert_eq!(client.recv_bytes(None, None).unwrap(), [33]);
        assert_eq!(
            fs::read(prior.join("CHECKPOINT_COMPLETE")).unwrap(),
            b"prior"
        );
        if let Some(error) = error {
            assert_eq!(result, Err(error));
            assert!(storage.home.find_checkpoint_at(37).is_none());
            assert!(!storage.directory.exists());
        } else {
            let output = result.unwrap();
            assert_eq!(output.state, (37, 12));
            assert_eq!(output.serialized_state.0, blob);
            assert_eq!(output.height, 37);
            assert_eq!(output.hash, hash);
            assert_eq!(output.evm_bytes, 38);
            assert_eq!(
                storage.home.find_checkpoint_at(37).unwrap().path,
                storage.directory
            );
        }
    }
}

#[test]
fn signed_gossip_policy_rejects_unlisted_public_signature() {
    use net_utils::WireSignature;
    use node_runtime::{GossipArtifact, GossipArtifacts, SignedGossipArtifact};
    use node115_consensus::signing::verification_primitives;

    let current = GossipArtifacts::load(Chain::Mainnet, |_| {
        Ok(GossipArtifact {
            index: 8,
            signers: [([3; 20], [5; 20])].into(),
            fraction: 0.5,
            oqf: None,
        })
    })
    .unwrap();
    let curve = verification_primitives().curve;
    let payload = br#"{"hyperliquid_index":9,"c":{"NodeArtifact":{"vts":{},"hf":0}}}"#;
    let mut public = [0; 65];
    public[0] = 1;
    public[32] = 1;
    let hash = node115_abci::blake3::blake3_hash(payload);
    assert!(action_wire::recover::recover_address(&curve, &public, &hash).is_ok());
    let sig = WireSignature::from_bytes(public);
    let invalid = WireSignature::from_bytes([0; 65]);
    let update = SignedGossipArtifact {
        payload,
        first: &[sig, invalid, sig, sig],
        second: &[sig],
    };
    assert_eq!(
        current.refresh(9, |chain, expected| update.verify(
            chain,
            Some(expected),
            &curve
        )),
        Err(NodeError::Config("invalid signatures (a)".into()))
    );
    let download=br#"{"b":[{"s":"0x1","r":"0x1","v":0}],"hvs":{"hyperliquid_index":9,"c":{"NodeArtifact":{"vts":{},"hf":0}}},"a":[["1","1",0],["0","0",0],["1","1",0],["1","1",0]]}"#;
    assert_eq!(
        current.refresh(9, |chain, expected| GossipArtifact::from_signed_json(
            download, chain, expected, &curve
        )),
        Err(NodeError::Config("invalid signatures (a)".into()))
    );
    let after = current.snapshot();
    assert_eq!(after.index, 8);
    assert_eq!(after.signers.get(&[3; 20]), Some(&[5; 20]));
    assert_eq!(after.fraction, 0.5);
}

#[test]
fn a_rejected_cache_and_remote_policy_leave_the_bootstrap_empty() {
    use node_runtime::{GossipArtifactIo, GossipArtifactRequest as Request, GossipArtifacts};
    use node115_consensus::signing::verification_primitives;
    struct Source(Vec<String>);
    impl GossipArtifactIo for Source {
        fn read(&mut self, chain: Chain, request: Request) -> Result<Vec<u8>, NodeError> {
            assert_eq!(chain, Chain::Testnet);
            self.0.push(request.path());
            match request{
                Request::Active=> Ok(b"19\n".to_vec()),
                Request::Cache | Request::Indexed(19)=> Ok(br#"{"hvs":{"hyperliquid_index":19,"c":{"NodeArtifact":{"vts":{},"hf":0.5}}},"a":[["1","1",0]],"b":[]}"#.to_vec()),
                _=>unreachable!()
            }
        }
        fn save(&mut self, _: Chain, _: &str) -> Result<(), NodeError> {
            panic!("unverified policy saved")
        }
        fn warn(&mut self, request: Request, error: &NodeError) {
            assert_eq!(*error, NodeError::Config("invalid signatures (a)".into()));
            self.0.push(format!("warning {}", request.path()));
        }
        fn wait(&mut self, delay: std::time::Duration) {
            self.0.push(format!("wait {}s", delay.as_secs()));
        }
    }
    let curve = verification_primitives().curve;
    let mut source = Source(vec![]);
    let state = GossipArtifacts::bootstrap(Chain::Testnet, &mut source, &curve);
    assert_eq!(state.snapshot().index, 0);
    assert!(!state.poll_once(&mut source, &curve));
    assert_eq!(state.snapshot().index, 0);
    assert_eq!(
        source.0,
        [
            "node_artifact_2.json",
            "warning node_artifact_2.json",
            "node-artifact-2/active",
            "node-artifact-2/19.json",
            "node-artifact-2/active",
            "node-artifact-2/19.json",
            "warning node-artifact-2/19.json",
            "wait 5s"
        ]
    );
}

#[cfg(unix)]
#[test]
fn mode_two_keeps_the_selected_connection_through_restore() {
    use hl_node::cli::CheckpointHandoff;
    use node_runtime::GossipConfigInner;
    use node_runtime::gossip_config::RootNodeIp;
    // Independent BLAKE3 fixture in RE-012 catchup-restore/fixture.py.
    const ROOT: [u8; 32] = [
        117, 172, 94, 62, 201, 171, 247, 234, 222, 16, 109, 82, 155, 228, 124, 19, 193, 23, 175,
        237, 197, 156, 154, 237, 239, 17, 224, 129, 7, 193, 82, 111,
    ];
    const LINKED: [u8; 32] = [
        71, 252, 243, 205, 108, 75, 63, 174, 114, 148, 88, 196, 133, 38, 143, 71, 29, 227, 35, 168,
        36, 162, 137, 4, 14, 13, 161, 54, 158, 65, 99, 184,
    ];
    let handoff = CheckpointHandoff::Missing(GossipConfigInner {
        root_node_ips: vec![RootNodeIp::Ip(Ipv4Addr::new(192, 0, 2, 9))],
        try_new_peers: false,
        chain: Chain::Testnet,
        reserved_peer_ips: Default::default(),
        n_gossip_peers: None,
        split_client_blocks: true,
    });
    let mut peers = handoff.catch_up_peers().unwrap();
    for (corrupt, empty, chain, reads, events, error) in [
        (true, false, Chain::Testnet, 0, "", "link"),
        (false, true, Chain::Testnet, 1, "", "page"),
        (false, false, Chain::Mainnet, 2, "B", "chain"),
        (false, false, Chain::Testnet, 2, "BC", "ok"),
    ] {
        let mut storage = Fixture::new();
        let mut restore = Restore {
            directory: storage.directory.clone(),
            events: String::new(),
            chain,
        };
        let mut count = 0;
        let read = |limit| {
            assert_eq!(limit, 4_000_000);
            count += 1;
            Ok(match count {
                1 if empty => EvmKvsMsg::Batch(vec![]),
                1 => EvmKvsMsg::Batch(vec![(ByteVec(b"state".to_vec()), ByteVec(vec![12]))]),
                2 => EvmKvsMsg::Done,
                _ => panic!("read beyond Done"),
            })
        };
        let result = peers
            .restore_state(
                || 0,
                |request| {
                    assert_eq!(request.peer.to_string(), "192.0.2.9:4001");
                    assert_eq!(request.reply_limit, 4_000_000_000);
                    let reply = AbciStreamGreeting::Kind0 {
                        blob: ByteVec(vec![0x92, 37, 12 ^ u8::from(corrupt)]),
                        height: 37,
                        hash: Box::new(GreetingHash::Maps {
                            first: LINKED,
                            left: vec![],
                            right: vec![],
                            last: ROOT,
                        }),
                    };
                    Ok((reply, read))
                },
                |vote, gate| {
                    assert!(matches!(gate, StateQuorum::Maps { .. }));
                    check_vote(vote, &LINKED);
                    true
                },
                &storage.receiver(),
                &mut storage,
                &mut restore,
            )
            .unwrap();
        assert_eq!((count, restore.events.as_str()), (reads, events));
        assert_eq!(storage.compacted, reads == 2);
        assert_eq!(storage.directory.exists(), error == "ok");
        match error {
            "link" => assert!(matches!(result, Err(NodeError::L1HashMismatch { .. }))),
            "page" => assert_eq!(result, Err(NodeError::EvmKvsRead("empty kv batch".into()))),
            "chain" => assert_eq!(result, Err(NodeError::Chain)),
            "ok" => {
                let joined = result.unwrap();
                assert_eq!(
                    (joined.state, joined.height, joined.evm_bytes),
                    ((37, 12), 37, 38)
                );
                assert_eq!(joined.serialized_state.0, [0x92, 37, 12]);
                assert!(storage.marker().is_file());
            }
            _ => unreachable!(),
        }
    }
}
