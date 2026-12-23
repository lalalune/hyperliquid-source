//! Real node #115 `ClientBlocks` wire decode + pre-execution Quorum Certificate
//! verification tests using real secp256k1 validator keys (deterministic test
//! seeds, offline loopback TCP only).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Cancel, OrderAction};
use action_wire::user::{ContainerMode, SignedAction};
use bincode_fork::{ByteVec, encode_to_vec, standard};
use global_constants::ChainName;
use hl_node::block_actions::encode_payload;
use action_wire::user::{L1Action, NamedAction};
use hl_node::block_actions::ActionResult;
use hl_node::client_block_sync::{
    ClientBlockSyncError, MIN_SIGNED_ACTION_BUNDLE_BYTES, QcConsensusHook, client_block_digest,
    consensus_sig_to_wire, decode_client_blocks_reply_exact, decode_signed_action_bundle,
    encode_client_blocks_reply, encode_signed_action_bundle, encode_single_client_wire,
    verify_client_batch_with_link, verify_wire_qc, wire_sig_to_consensus,
};
use hl_node::engine::{
    NodeBlock, NodeEngine, StrictConsensusHook, VerifiedClientBlockSink,
};
use hl_node::loopback_sync::{
    ClientBlocksPeer, ClientBlocksServer, QcFollower,
};
use hl_node::peer_loopback::run_verified_client_block_sync;
use hl_node::perp_ledger::PerpMarket;
use net_utils::{
    AbciStreamGreeting, FramedTcpStream, GossipRpcRequest, GossipRpcResponse, GossipStatus,
    GreetingHash, Hardfork,
};
use node_runtime::peer_sync::{
    ClientBatchError, ConsensusHook, MemoryBlockStore, NvExecution, NvProposers,
    serve_one_gossip_rpc, sync_client_blocks,
};
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_certificate_caller::Decision;
use node115_client_block_success::{
    AdmittedTimestamp, Attachment, Block, Client, CommitProof, Header, Parent, QuorumCertificate,
    QuorumVote, Signature as WireSignature, TimeoutCertificate, TimeoutVote, admit_timestamp,
};
use node115_consensus::{
    BlockAdmissionError, BlockProposerProvider, BlockRuleError, Context,
    TimeoutSigningPayload, nested_certificate::{
        Output as CertOutput, Rejection as CertRejection, Verdict as CertVerdict,
        digest::{digest as vote_digest},
        history::{Rounds, StakeHistory},
        keccak::keccak256,
        signer::VoteFrame,
        stake::{StakeMap, StakeSet},
    },
    tc_verify::TcVerifyError,
    verification_primitives,
};
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use secp256k1::{Message, PublicKey, Secp256k1, SecretKey};

const TEST_LIMIT: u64 = 10_000_000;
const BASE_UNIX_SECS: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hl-qc-sync-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        Self(unique_temp_dir(label))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic test validator identity with real secp256k1 signing capability.
#[derive(Clone)]
struct TestValidator {
    secret: SecretKey,
    address: [u8; 20],
    stake: u64,
}

impl TestValidator {
    fn from_seed(seed_byte: u8, stake: u64) -> Self {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[seed_byte; 32]).expect("valid test secp256k1 key");
        let pubkey = PublicKey::from_secret_key(&secp, &secret);
        let uncompressed = pubkey.serialize_uncompressed();
        let digest = keccak256(&uncompressed[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&digest[12..32]);
        Self {
            secret,
            address,
            stake,
        }
    }

    /// Sign `digest` producing the exact `#115` 65-byte little-endian `(r_le, s_le, v)` layout
    /// recovered by `0x1536a90` (`node115-nested-certificate-decision::recover`).
    fn sign_digest_wire(&self, digest: &[u8; 32]) -> WireSignature {
        let secp = Secp256k1::signing_only();
        let (rec_id, compact) = secp
            .sign_ecdsa_recoverable(&Message::from_digest(*digest), &self.secret)
            .serialize_compact();
        let mut sig = [0u8; 65];
        for i in 0..32 {
            sig[i] = compact[31 - i];
            sig[32 + i] = compact[63 - i];
        }
        sig[64] = 27 + (rec_id.to_i32() as u8);
        consensus_sig_to_wire(&sig)
    }

    fn sign_block(&self, header: &Header) -> WireSignature {
        let digest = client_block_digest(header);
        self.sign_digest_wire(&digest)
    }

    fn sign_vote(&self, pair: [u64; 2], f30: u64, f38: u64, f40: u64, hash: [u8; 32]) -> QuorumVote {
        let frame = VoteFrame {
            hash,
            pair,
            f30,
            f38,
            f40,
            signer: self.address,
        };
        let digest = vote_digest(&frame);
        QuorumVote {
            signer: self.address,
            signature: self.sign_digest_wire(&digest),
        }
    }

    fn sign_timeout(&self, pair: [u64; 2], timeout_round: u64, high_qc_round: u64) -> TimeoutVote {
        let payload = TimeoutSigningPayload {
            signer: self.address,
            hardfork_version: pair[0],
            hardfork_round: pair[1],
            timeout_round,
            high_qc_round,
        };
        let encoded = payload.encode_signing_bytes().expect("timeout signing bytes");
        let mut preimage = Vec::with_capacity(29 + encoded.len());
        preimage.extend_from_slice(b"Hyperliquid Consensus Payload");
        preimage.extend_from_slice(&encoded);
        let digest = keccak256(&preimage);
        TimeoutVote {
            signer: self.address,
            field: high_qc_round,
            signature: self.sign_digest_wire(&digest),
        }
    }
}

struct TestCluster {
    pair: [u64; 2],
    quorum_fraction: f64,
    validators: Vec<TestValidator>,
}

impl TestCluster {
    fn four_equal() -> Self {
        Self::with_stakes(&[(0x11, 25), (0x22, 25), (0x33, 25), (0x44, 25)], [1, 0], 0.6)
    }

    fn with_stakes(specs: &[(u8, u64)], pair: [u64; 2], quorum_fraction: f64) -> Self {
        let mut validators: Vec<TestValidator> = specs
            .iter()
            .map(|&(seed, stake)| TestValidator::from_seed(seed, stake))
            .collect();
        validators.sort_by_key(|v| v.address);
        Self {
            pair,
            quorum_fraction,
            validators,
        }
    }

    fn execution(&self) -> NvExecution<NvProposers> {
        let stake_set = StakeSet {
            stakes: StakeMap::tree(self.validators.iter().map(|v| (v.address, v.stake))),
            validators: self.validators.iter().map(|v| v.address).collect(),
            validator_count: self.validators.len() as u64,
        };
        let mut jailed = BTreeMap::new();
        jailed.insert(self.pair[1], BTreeSet::new());
        NvExecution {
            context: Context {
                pair: self.pair,
                quorum_fraction_bits: self.quorum_fraction.to_bits(),
            },
            history: StakeHistory::new(
                Rounds::tree([(self.pair[1], stake_set)]),
                self.pair[1],
                self.pair[1],
                0,
            ),
            proposers: NvProposers {
                jailed,
                base: self.pair[1],
                extra_members: BTreeSet::new(),
            },
        }
    }

    fn scheduled_proposer(&self, block_round: u64, stake_round: u64) -> &TestValidator {
        let state = self.execution();
        let addr = hl_node::gossip::ExecutionProposers(&state)
            .proposer_for_block(block_round, stake_round)
            .expect("scheduled proposer");
        self.validators
            .iter()
            .find(|v| v.address == addr)
            .expect("proposer in cluster")
    }

    fn genesis_qc(&self) -> QuorumCertificate {
        QuorumCertificate {
            fields: [self.pair[0], self.pair[1], self.pair[1], self.pair[1], self.pair[1]],
            hash: [0u8; 32],
            votes: Vec::new(),
        }
    }

    fn make_qc(
        &self,
        f30: u64,
        f38: u64,
        f40: u64,
        hash: [u8; 32],
        voter_indices: &[usize],
    ) -> QuorumCertificate {
        let votes = voter_indices
            .iter()
            .map(|&idx| self.validators[idx].sign_vote(self.pair, f30, f38, f40, hash))
            .collect();
        QuorumCertificate {
            fields: [self.pair[0], self.pair[1], f30, f38, f40],
            hash,
            votes,
        }
    }

    fn timestamp(&self, round: u64) -> AdmittedTimestamp {
        admit_timestamp(BASE_UNIX_SECS + (round as i64), 0).expect("valid timestamp")
    }

    fn build_block(
        &self,
        parent: Parent,
        block_round: u64,
        stake_round: u64,
        attachments: Vec<Vec<u8>>,
    ) -> Client {
        let proposer = self.scheduled_proposer(block_round, stake_round);
        let attachment_rows: Vec<Attachment> = attachments
            .into_iter()
            .map(|bytes| Attachment {
                hash: keccak256(&bytes),
                bytes,
            })
            .collect();
        let header = Header {
            address: proposer.address,
            hashes: attachment_rows.iter().map(|a| a.hash).collect(),
            timestamp: self.timestamp(block_round),
            parent,
        };
        let signature = proposer.sign_block(&header);
        Client {
            block: Block {
                signature,
                header,
                commit_proof: None,
            },
            attachments: attachment_rows,
        }
    }

    fn attach_commit_proof(
        &self,
        client: &mut Client,
        block_round: u64,
        parent_round: u64,
        stake_round: u64,
        voter_indices: &[usize],
    ) -> QuorumCertificate {
        let block_hash = client_block_digest(&client.block.header);
        let qc_for_block = self.make_qc(block_round, parent_round, stake_round, block_hash, voter_indices);
        let child_round = block_round + 1;
        let child_proposer = self.scheduled_proposer(child_round, stake_round);
        let child_header = Header {
            address: child_proposer.address,
            hashes: Vec::new(),
            timestamp: self.timestamp(child_round),
            parent: Parent::QuorumCertificate(qc_for_block.clone()),
        };
        let child_sig = child_proposer.sign_block(&child_header);
        let child_hash = client_block_digest(&child_header);
        let commit_qc = self.make_qc(child_round, block_round, stake_round, child_hash, voter_indices);
        client.block.commit_proof = Some(CommitProof {
            signature: child_sig,
            header: child_header,
            quorum_certificate: commit_qc,
        });
        qc_for_block
    }

    /// Build a valid chain of `count` consecutive QC blocks starting after `(start_qc, start_round)`.
    /// Returns `(clients, final_block_qc)` where `final_block_qc` certifies the last block in `clients`.
    fn build_qc_chain(
        &self,
        start_qc: QuorumCertificate,
        payloads: Vec<Vec<Vec<u8>>>,
        voter_indices: &[usize],
    ) -> (Vec<Client>, QuorumCertificate) {
        assert!(!payloads.is_empty());
        let stake_round = self.pair[1];
        let mut parent_qc = start_qc;
        let mut clients = Vec::with_capacity(payloads.len());
        let total = payloads.len();
        let mut last_qc = None;
        for (i, attachments) in payloads.into_iter().enumerate() {
            let parent_round = parent_qc.fields[2];
            let block_round = parent_round + 1;
            let mut client = self.build_block(
                Parent::QuorumCertificate(parent_qc),
                block_round,
                stake_round,
                attachments,
            );
            if i + 1 == total {
                let final_qc = self.attach_commit_proof(
                    &mut client,
                    block_round,
                    parent_round,
                    stake_round,
                    voter_indices,
                );
                parent_qc = final_qc.clone();
                last_qc = Some(final_qc);
            } else {
                let hash = client_block_digest(&client.block.header);
                parent_qc = self.make_qc(block_round, parent_round, stake_round, hash, voter_indices);
            }
            clients.push(client);
        }
        (clients, last_qc.expect("final qc"))
    }
}

fn encode_clients(clients: &[Client]) -> Vec<u8> {
    let refs: Vec<&Client> = clients.iter().collect();
    encode_client_blocks_reply(&refs).expect("encode #115 ClientBlocks")
}

fn assert_engine_unchanged(
    engine: &NodeEngine,
    height: u64,
    round: u64,
    committed: u64,
    root: [u8; 32],
    verified_len: usize,
) {
    assert_eq!(engine.latest_height(), height, "height mutated on rejected batch");
    assert_eq!(engine.latest_round(), round, "round mutated on rejected batch");
    assert_eq!(engine.committed_round(), committed, "committed_round mutated on rejected batch");
    assert_eq!(engine.abci_state_root(), root, "state root mutated on rejected batch");
    assert_eq!(engine.verified_clients().len(), verified_len, "verified_clients mutated");
}

#[test]
fn wire_roundtrip_multi_validator_qc_batch_and_node115_fixture_byte_for_byte() {
    let cluster = TestCluster::four_equal();
    let (clients, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"tx-alpha".to_vec()], vec![], vec![b"tx-beta".to_vec(), b"tx-gamma".to_vec()]],
        &[0, 1, 2],
    );
    let wire = encode_clients(&clients);
    let decoded = decode_client_blocks_reply_exact(&wire, TEST_LIMIT)
        .expect("decode valid #115 ClientBlocks")
        .expect("Ok variant");
    assert_eq!(decoded, clients);
    let reencoded = encode_clients(&decoded);
    assert_eq!(reencoded, wire, "multi-validator #115 ClientBlocks must round-trip byte for byte");

    // Also round-trip binary-pinned #115 fixture payloads from RE-012-node115-gossip-client-batch.
    let cases = include_str!(
        "../../../research/work-items/RE-012-node115-gossip-client-batch/cases.tsv"
    );
    for line_idx in [1usize, 2usize] {
        let hex = cases
            .lines()
            .nth(line_idx)
            .expect("fixture line")
            .split('\t')
            .nth(2)
            .expect("wire hex column");
        let raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let decoded_fixture = decode_client_blocks_reply_exact(&raw, TEST_LIMIT)
            .expect("decode pinned #115 fixture")
            .expect("Ok fixture");
        assert!(!decoded_fixture.is_empty());
        let first_reencoded = encode_clients(&decoded_fixture);
        let decoded_again = decode_client_blocks_reply_exact(&first_reencoded, TEST_LIMIT)
            .expect("re-decode fixture")
            .expect("Ok fixture");
        assert_eq!(decoded_again, decoded_fixture);
        assert_eq!(encode_clients(&decoded_again), first_reencoded);
    }
}

#[test]
fn positive_multi_validator_quorum_acceptance_execution_chaining_and_timeout_skip() {
    let dir = TempDir::new("positive-exec");
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();

    // Prepare a real signed Cancel action inside block 2's #115 attachment.
    let now_ms = (BASE_UNIX_SECS as u64) * 1_000;
    let body = OrderAction::Cancel {
        cancels: vec![Cancel { asset: 7, oid: 1 }],
        f: false,
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let mut sig = [1u8; 65];
    sig[64] = 27;
    let signed_cancel = SignedAction {
        signature: sig,
        vault_address: None,
        action: &body,
        is_frontend: false,
        nonce: now_ms,
        expires_after: None,
    };
    let curve = verification_primitives().curve;
    let user = signed_cancel
        .recover_named_signer(ChainSelector::Testnet, &curve)
        .unwrap();
    let cancel_payload = encode_payload(now_ms, &[signed_cancel]).unwrap();

    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    for asset in 0..=7 {
        engine.perps_mut().markets.push(PerpMarket {
            name: format!("COIN{asset}"),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 100,
            mark_px: 100,
        });
    }
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    for oid in [1, 2] {
        let mut risk = UnboundedRiskOracle::default();
        engine
            .books_mut()
            .insert_order(
                7,
                InsertOrderRequest {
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
                },
                &mut risk,
                &mut NoopOverflowSink,
            )
            .unwrap();
    }

    // Batch 1: rounds 1..=3 with 3-of-4 validators (75/100 > 2/3 AND 3 > 0.6 * 4 = 2.4).
    let (batch1, qc3) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"block-1-tx".to_vec()], vec![cancel_payload], vec![]],
        &[0, 1, 2],
    );
    let wire1 = encode_clients(&batch1);
    let summary1 = engine
        .apply_verified_client_blocks(&wire1, TEST_LIMIT, &consensus)
        .expect("3-of-4 quorum batch must verify and execute");
    assert_eq!(summary1.blocks_applied, 3);
    assert_eq!(summary1.start_round, 1);
    assert_eq!(summary1.end_round, 3);
    assert_eq!(summary1.committed_round, 3);
    assert_eq!(engine.latest_height(), 3);
    assert_eq!(engine.latest_round(), 3);
    assert_eq!(engine.committed_round(), 3);
    assert_eq!(engine.verified_clients().len(), 3);
    assert_eq!(engine.verified_client_bounds(), Some((0, 3)));
    // Order 1 was cancelled by block 2's verified attachment; order 2 stays open.
    let remaining_oids: Vec<u64> = engine
        .open_orders_for_user(&user)
        .into_iter()
        .map(|(_, order)| order.oid)
        .collect();
    assert_eq!(remaining_oids, vec![2]);

    // Batch 2: rounds 4..=5 chaining directly onto qc3 with a different 3-of-4 quorum subset [1, 2, 3].
    let (batch2, qc5) = cluster.build_qc_chain(
        qc3,
        vec![vec![b"block-4-tx".to_vec()], vec![b"block-5-tx".to_vec()]],
        &[1, 2, 3],
    );
    let wire2 = encode_clients(&batch2);
    let summary2 = engine
        .apply_verified_client_blocks(&wire2, TEST_LIMIT, &consensus)
        .expect("chained batch 2 must verify and execute");
    assert_eq!(summary2.blocks_applied, 2);
    assert_eq!(summary2.start_round, 4);
    assert_eq!(summary2.end_round, 5);
    assert_eq!(summary2.committed_round, 5);
    assert_eq!(engine.latest_height(), 5);
    assert_eq!(engine.latest_round(), 5);

    // Batch 3: TimeoutCertificate skipping round 6 -> block at round 7 with real secp256k1 timeout votes.
    let tc_round = 6u64;
    let tc_votes = [0, 2, 3]
        .iter()
        .map(|&idx| cluster.validators[idx].sign_timeout(cluster.pair, tc_round, 5))
        .collect();
    let tc = TimeoutCertificate {
        field: tc_round,
        quorum_certificate: qc5,
        votes: tc_votes,
    };
    let mut timeout_client = cluster.build_block(
        Parent::Timeout {
            certificate: tc,
            quorum_certificate: None,
        },
        7,
        0,
        vec![b"post-timeout-round-7".to_vec()],
    );
    cluster.attach_commit_proof(&mut timeout_client, 7, 5, 0, &[0, 1, 3]);
    let wire3 = encode_clients(&[timeout_client]);
    let summary3 = engine
        .apply_verified_client_blocks(&wire3, TEST_LIMIT, &consensus)
        .expect("timeout-skip block with valid 3-of-4 TC + CommitProof must verify");
    assert_eq!(summary3.blocks_applied, 1);
    assert_eq!(summary3.start_round, 7);
    assert_eq!(summary3.end_round, 7);
    assert_eq!(summary3.committed_round, 7);
    assert_eq!(engine.latest_height(), 6);
    assert_eq!(engine.latest_round(), 7);
}

#[test]
fn loopback_tcp_sync_server_follower_peer_loopback_and_consensus_hook() {
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();

    // Seed executes two verified batches (rounds 1..=3 and 4..=5), creating a
    // multi-commit-point retained stream of 5 verified #115 Client blocks.
    let seed_dir = TempDir::new("seed");
    let mut seed = NodeEngine::open_or_restore(ChainName::Testnet, &seed_dir.0).unwrap();
    let (batch1, qc3) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"b1".to_vec()], vec![b"b2".to_vec()], vec![b"b3".to_vec()]],
        &[0, 1, 2],
    );
    let (batch2, _) = cluster.build_qc_chain(
        qc3,
        vec![vec![b"b4".to_vec()], vec![b"b5".to_vec()]],
        &[0, 2, 3],
    );
    seed.apply_verified_client_blocks(&encode_clients(&batch1), TEST_LIMIT, &consensus)
        .unwrap();
    seed.apply_verified_client_blocks(&encode_clients(&batch2), TEST_LIMIT, &consensus)
        .unwrap();
    seed.persist_checkpoint().unwrap();
    let expected_root = seed.abci_state_root();
    let expected_digest = seed.last_verified_block_digest().unwrap();

    // 1. End-to-end `peer_loopback::run_verified_client_block_sync` over 127.0.0.1:0.
    let follower_a_dir = TempDir::new("follower-a");
    let mut follower_a = NodeEngine::open_or_restore(ChainName::Testnet, &follower_a_dir.0).unwrap();
    let report = run_verified_client_block_sync(&seed, &mut follower_a, &consensus)
        .expect("verified loopback peer sync");
    assert_eq!(report.blocks_synced, 5);
    assert_eq!(report.follower_height, 5);
    assert_eq!(report.follower_abci_root, expected_root);
    assert_eq!(follower_a.latest_round(), 5);
    assert_eq!(follower_a.committed_round(), 5);
    assert_eq!(follower_a.last_verified_block_digest(), Some(expected_digest));

    // 2. End-to-end `ClientBlocksServer` + `QcFollower` + checkpoint persistence & restart.
    let shared_seed = Arc::new(RwLock::new(seed));
    let server = ClientBlocksServer::bind(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &shared_seed,
    )
    .expect("bind loopback ClientBlocksServer");

    let follower_b_dir = TempDir::new("follower-b");
    let follower_b = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Testnet, &follower_b_dir.0).unwrap(),
    ));
    let shared_consensus = Arc::new(Mutex::new(cluster.execution()));
    let mut qc_follower = QcFollower::new(
        Arc::clone(&follower_b),
        Arc::clone(&shared_consensus),
        vec![server.peer()],
    );
    qc_follower.poll().expect("QcFollower poll");
    assert_eq!(
        qc_follower.reported_states().get(&server.peer()).map(String::as_str),
        Some("in sync")
    );
    {
        let eng = follower_b.read().unwrap();
        assert_eq!(eng.latest_height(), 5);
        assert_eq!(eng.latest_round(), 5);
        assert_eq!(eng.committed_round(), 5);
        assert_eq!(eng.abci_state_root(), expected_root);
        assert_eq!(eng.verified_clients().len(), 5);
    }
    drop(server);
    drop(qc_follower);
    drop(follower_b);

    // Restart follower_b from persisted checkpoint and confirm state root, height,
    // and last verified block digest survive across process restarts.
    let restored = NodeEngine::open_or_restore(ChainName::Testnet, &follower_b_dir.0).unwrap();
    assert_eq!(restored.restored_from_checkpoint(), Some(5));
    assert_eq!(restored.latest_height(), 5);
    assert_eq!(restored.latest_round(), 5);
    assert_eq!(restored.committed_round(), 5);
    assert_eq!(restored.abci_state_root(), expected_root);
    assert_eq!(restored.last_verified_block_digest(), Some(expected_digest));

    // 3. `StrictConsensusHook::with_quorum_verifier` (`QcConsensusHook`) + `VerifiedClientBlockSink`
    //    wired directly into `node_runtime::peer_sync::sync_client_blocks` across multiple
    //    CommitProof-terminated batches (rounds 1..=3 and 4..=5) in a single sync call.
    let hook = StrictConsensusHook::with_quorum_verifier(Arc::new(Mutex::new(cluster.execution())));
    let mut store = MemoryBlockStore::new();
    for (idx, client) in batch1.iter().chain(batch2.iter()).enumerate() {
        store.insert_existing((idx + 1) as u64, encode_single_client_wire(client).unwrap());
    }
    let listener = net_utils::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let srv = thread::spawn(move || serve_one_gossip_rpc(&listener, &[], &store, None).unwrap());
    let follower_c_dir = TempDir::new("follower-c");
    let mut follower_c = NodeEngine::open_or_restore(ChainName::Testnet, &follower_c_dir.0).unwrap();
    let mut sink = VerifiedClientBlockSink::new(&mut follower_c, &consensus);
    let synced = sync_client_blocks(addr, 1, 5, &hook, &mut sink).expect("sync via QcConsensusHook");
    srv.join().unwrap();
    assert_eq!(synced, 5);
    assert_eq!(sink.pending_len(), 0);
    assert_eq!(follower_c.latest_height(), 5);
    assert_eq!(follower_c.latest_round(), 5);
    assert_eq!(follower_c.committed_round(), 5);
    assert_eq!(follower_c.abci_state_root(), expected_root);
    assert_eq!(follower_c.last_verified_block_digest(), Some(expected_digest));
}

#[test]
fn negative_controls_wrong_signature_domain_and_wrong_proposer_rejected_before_execution() {
    let dir = TempDir::new("neg-sig");
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    let init_root = engine.abci_state_root();

    let (base_batch, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"tx1".to_vec()], vec![b"tx2".to_vec()]],
        &[0, 1, 2],
    );

    // 1. Corrupted vote signature in parent QC of block 2 -> BadSignature (tag 0x02).
    {
        let mut bad = base_batch.clone();
        let Parent::QuorumCertificate(qc) = &mut bad[1].block.header.parent else {
            unreachable!()
        };
        qc.votes[0].signature.limbs[0] ^= 1;
        // Re-sign block 2 so proposer sig passes and QC vote check is explicitly reached!
        let p2 = cluster.scheduled_proposer(2, 0);
        bad[1].block.signature = p2.sign_block(&bad[1].block.header);
        cluster.attach_commit_proof(&mut bad[1], 2, 1, 0, &[0, 1, 2]);
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&bad), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                    BlockAdmissionError::BlockRulesRejected(BlockRuleError::QcRejected(
                        CertOutput::Forwarded(CertVerdict::Rejected(CertRejection::BadSignature))
                    ))
                ))
            ),
            "expected QC BadSignature, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 2. Corrupted vote signature in CommitProof's commit QC -> BadSignature (tag 0x02).
    {
        let mut bad = base_batch.clone();
        let proof = bad[1].block.commit_proof.as_mut().unwrap();
        proof.quorum_certificate.votes[2].signature.limbs[3] ^= 0x80;
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&bad), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::CommitProof(
                    Decision::Nested(CertOutput::Forwarded(CertVerdict::Rejected(
                        CertRejection::BadSignature
                    )))
                ))
            ),
            "expected CommitProof BadSignature, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 3. Corrupted block proposer signature -> InvalidSigner.
    {
        let mut bad = base_batch.clone();
        bad[0].block.signature.limbs[0] ^= 1;
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&bad), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                    BlockAdmissionError::InvalidSigner
                ))
            ),
            "expected InvalidSigner, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 4. Wrong signing domain: proposer signs keccak256 without "Hyperliquid Consensus Payload".
    {
        let mut bad = base_batch.clone();
        let p1 = cluster.scheduled_proposer(1, 0);
        let wrong_domain_digest = keccak256(b"wrong-domain-preimage");
        bad[0].block.signature = p1.sign_digest_wire(&wrong_domain_digest);
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&bad), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                    BlockAdmissionError::InvalidSigner
                ))
            ),
            "expected domain-mismatch InvalidSigner, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 5. Wrong proposer: valid real secp256k1 signature by an IN-SET validator who is
    //    NOT the scheduled proposer for round 1 -> UnexpectedProposer (tag 0x0d).
    {
        let mut bad = base_batch.clone();
        let scheduled = cluster.scheduled_proposer(1, 0).address;
        let wrong_proposer = cluster
            .validators
            .iter()
            .find(|v| v.address != scheduled)
            .expect("another validator");
        bad[0].block.header.address = wrong_proposer.address;
        bad[0].block.signature = wrong_proposer.sign_block(&bad[0].block.header);
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&bad), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                    BlockAdmissionError::BlockRulesRejected(BlockRuleError::UnexpectedProposer { .. })
                ))
            ),
            "expected UnexpectedProposer, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }
}

#[test]
fn negative_controls_missing_voter_sub_quorum_exact_two_thirds_fraction_and_unknown_voter() {
    let dir = TempDir::new("neg-quorum");
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    let init_root = engine.abci_state_root();

    // 1. Missing voter in parent QC: 2-of-4 validators = 50/100 stake -> QuorumNotReached (0x07).
    {
        let (batch, _) = cluster.build_qc_chain(
            cluster.genesis_qc(),
            vec![vec![b"tx1".to_vec()], vec![b"tx2".to_vec()]],
            &[0, 1],
        );
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&batch), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                    BlockAdmissionError::BlockRulesRejected(BlockRuleError::QcRejected(
                        CertOutput::Forwarded(CertVerdict::Rejected(
                            CertRejection::QuorumNotReached
                        ))
                    ))
                ))
            ),
            "expected parent QC QuorumNotReached, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 2. Missing voter in CommitProof QC only (parent QC has 3-of-4, commit QC has 2-of-4).
    {
        let (mut batch, _) = cluster.build_qc_chain(
            cluster.genesis_qc(),
            vec![vec![b"tx1".to_vec()], vec![b"tx2".to_vec()]],
            &[0, 1, 2],
        );
        let proof = batch[1].block.commit_proof.as_mut().unwrap();
        proof.quorum_certificate.votes.pop();
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&batch), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::CommitProof(
                    Decision::Nested(CertOutput::Forwarded(CertVerdict::Rejected(
                        CertRejection::QuorumNotReached
                    )))
                ))
            ),
            "expected CommitProof QC QuorumNotReached, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 3. Exact 2/3 stake boundary (200/300): strict `3 * 200 > 2 * 300` is FALSE -> QuorumNotReached.
    {
        let c3 = TestCluster::with_stakes(&[(0x11, 100), (0x22, 100), (0x33, 100)], [1, 0], 0.0);
        let c3_state = c3.execution();
        let qc_exact_two_thirds = c3.make_qc(1, 0, 0, [0xab; 32], &[0, 1]);
        let err = verify_wire_qc(&qc_exact_two_thirds, &c3_state.context, &c3_state.history)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::QcRejected(CertOutput::Forwarded(CertVerdict::Rejected(
                    CertRejection::QuorumNotReached
                )))
            ),
            "exact 2/3 must fail strict > 2/3 quorum, got {err:?}"
        );
        // Adding the 3rd validator (300/300) passes!
        let qc_pass = c3.make_qc(1, 0, 0, [0xab; 32], &[0, 1, 2]);
        verify_wire_qc(&qc_pass, &c3_state.context, &c3_state.history)
            .expect("300/300 must pass");
    }

    // 4. Validator-count fraction gate (0x595bc40): 1 whale has 80/100 stake (> 2/3 stake!),
    //    but 1 <= 0.6 * 4 (2.4) -> QuorumNotReached!
    {
        let whale = TestCluster::with_stakes(
            &[(0x11, 80), (0x22, 7), (0x33, 7), (0x44, 6)],
            [1, 0],
            0.6,
        );
        let whale_state = whale.execution();
        let whale_idx = whale
            .validators
            .iter()
            .position(|v| v.stake == 80)
            .unwrap();
        let qc_whale_only = whale.make_qc(1, 0, 0, [0xcd; 32], &[whale_idx]);
        let err = verify_wire_qc(&qc_whale_only, &whale_state.context, &whale_state.history)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::QcRejected(CertOutput::Forwarded(CertVerdict::Rejected(
                    CertRejection::QuorumNotReached
                )))
            ),
            "single whale failing 0.6 validator-count fraction must be rejected, got {err:?}"
        );
    }

    // 5. Unknown / unlisted voter -> UnknownSigner (tag 0x2c).
    {
        let outsider = TestValidator::from_seed(0x99, 100);
        let mut qc = cluster.make_qc(1, 0, 0, [0xef; 32], &[0, 1, 2]);
        qc.votes
            .push(outsider.sign_vote(cluster.pair, 1, 0, 0, [0xef; 32]));
        let err = verify_wire_qc(&qc, &consensus.context, &consensus.history).unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::QcRejected(CertOutput::Forwarded(CertVerdict::Rejected(
                    CertRejection::UnknownSigner { address }
                ))) if address == outsider.address
            ),
            "expected UnknownSigner for outsider, got {err:?}"
        );
    }

    // 6. Empty votes on a post-genesis QC -> QuorumNotReached.
    {
        let empty_qc = cluster.make_qc(1, 0, 0, [0x55; 32], &[]);
        let err = verify_wire_qc(&empty_qc, &consensus.context, &consensus.history).unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::QcRejected(CertOutput::Forwarded(CertVerdict::Rejected(
                    CertRejection::QuorumNotReached
                )))
            ),
            "empty post-genesis QC must be rejected, got {err:?}"
        );
    }
}

#[test]
fn negative_controls_duplicate_voter_stuffing_and_last_row_overwrite() {
    let dir = TempDir::new("neg-dup");
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    let init_root = engine.abci_state_root();

    // 1. Stake-stuffing attack: V0 (25) + V1 (25) + duplicate V0 (25) = naive 75 > 66.67,
    //    but unique stake is only 50/100 -> MUST be rejected (QuorumNotReached, tag 0x07)!
    {
        let (mut batch, _) = cluster.build_qc_chain(
            cluster.genesis_qc(),
            vec![vec![b"tx1".to_vec()], vec![b"tx2".to_vec()]],
            &[0, 1, 2],
        );
        // Replace block 2's parent QC with [V0, V1, V0] (duplicate valid vote from V0!).
        let b1_hash = client_block_digest(&batch[0].block.header);
        let stuffed_qc = cluster.make_qc(1, 0, 0, b1_hash, &[0, 1, 0]);
        assert_eq!(stuffed_qc.votes.len(), 3);
        batch[1].block.header.parent = Parent::QuorumCertificate(stuffed_qc.clone());
        let p2 = cluster.scheduled_proposer(2, 0);
        batch[1].block.signature = p2.sign_block(&batch[1].block.header);
        cluster.attach_commit_proof(&mut batch[1], 2, 1, 0, &[0, 1, 2]);

        // Both wire-decoded path AND direct un-normalized Client path must reject!
        let wire = encode_clients(&batch);
        let err_wire = engine
            .apply_verified_client_blocks(&wire, TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err_wire,
                ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                    BlockAdmissionError::BlockRulesRejected(BlockRuleError::QcRejected(
                        CertOutput::Forwarded(CertVerdict::Rejected(
                            CertRejection::QuorumNotReached
                        ))
                    ))
                ))
            ),
            "duplicate voter wire stuffing must fail QuorumNotReached, got {err_wire:?}"
        );
        let err_direct = verify_client_batch_with_link(&batch, 0, None, &consensus).unwrap_err();
        assert!(matches!(
            err_direct,
            ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                BlockAdmissionError::BlockRulesRejected(BlockRuleError::QcRejected(
                    CertOutput::Forwarded(CertVerdict::Rejected(CertRejection::QuorumNotReached))
                ))
            ))
        ));
        let err_qc = verify_wire_qc(&stuffed_qc, &consensus.context, &consensus.history).unwrap_err();
        assert!(matches!(
            err_qc,
            ClientBlockSyncError::QcRejected(CertOutput::Forwarded(CertVerdict::Rejected(
                CertRejection::QuorumNotReached
            )))
        ));
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 2. Valid-then-corrupt duplicate overwrite (#115 `0x4de6470` last-row-wins):
    //    [V0(valid), V1(valid), V2(valid), V0(corrupt)] -> BadSignature (tag 0x02).
    {
        let mut qc = cluster.make_qc(1, 0, 0, [0x42; 32], &[0, 1, 2]);
        let mut corrupt_v0 = qc.votes[0];
        corrupt_v0.signature.limbs[0] ^= 0xff;
        qc.votes.push(corrupt_v0);
        let err = verify_wire_qc(&qc, &consensus.context, &consensus.history).unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::QcRejected(CertOutput::Forwarded(CertVerdict::Rejected(
                    CertRejection::BadSignature
                )))
            ),
            "last duplicate row with corrupt sig must reject with BadSignature, got {err:?}"
        );
    }

    // 3. Duplicate TC voter stuffing: [V0, V1, V0] -> QuorumFailed (tag 0x08).
    {
        let (batch1, qc1) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![]], &[0, 1, 2]);
        let tc = TimeoutCertificate {
            field: 2,
            quorum_certificate: qc1,
            votes: [0, 1, 0]
                .iter()
                .map(|&idx| cluster.validators[idx].sign_timeout(cluster.pair, 2, 1))
                .collect(),
        };
        let mut b3 = cluster.build_block(
            Parent::Timeout {
                certificate: tc,
                quorum_certificate: None,
            },
            3,
            0,
            vec![],
        );
        cluster.attach_commit_proof(&mut b3, 3, 1, 0, &[0, 1, 2]);
        let mut combined = vec![batch1[0].clone(), b3];
        combined[0].block.commit_proof = None;
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&combined), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::SignedBlock(
                    BlockAdmissionError::BlockRulesRejected(BlockRuleError::TcRejected(
                        TcVerifyError::QuorumFailed
                    ))
                ))
            ),
            "duplicate TC voter stuffing must fail TcVerifyError::QuorumFailed, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }
}

#[test]
fn negative_controls_skipped_height_wrong_round_hash_hardfork_and_tampered_tx() {
    let dir = TempDir::new("neg-round");
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    let init_root = engine.abci_state_root();

    let (batch, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"tx-1".to_vec()], vec![b"tx-2".to_vec()], vec![b"tx-3".to_vec()]],
        &[0, 1, 2],
    );

    // 1. Skipped initial height/round: send blocks [2, 3] when engine is at round 0.
    {
        let skipped = vec![batch[1].clone(), batch[2].clone()];
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&skipped), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::ParentRound {
                    found: 1,
                    expected: 0
                })
            ),
            "expected ParentRound mismatch on skipped height, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 2. Skipped mid-batch height/round: send blocks [1, 3] (omitting block 2).
    {
        let mut gap = vec![batch[0].clone(), batch[2].clone()];
        gap[0].block.commit_proof = None;
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&gap), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::ParentRound {
                    found: 2,
                    expected: 1
                })
            ),
            "expected mid-batch ParentRound mismatch, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 3. Parent hash mismatch: block 2 links to a different block digest at round 1.
    {
        let mut forked = vec![batch[0].clone(), batch[1].clone()];
        let wrong_hash = [0xdd; 32];
        let forked_qc = cluster.make_qc(1, 0, 0, wrong_hash, &[0, 1, 2]);
        forked[1].block.header.parent = Parent::QuorumCertificate(forked_qc);
        let p2 = cluster.scheduled_proposer(2, 0);
        forked[1].block.signature = p2.sign_block(&forked[1].block.header);
        cluster.attach_commit_proof(&mut forked[1], 2, 1, 0, &[0, 1, 2]);
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&forked), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::ParentHash { found, .. })
                    if found == wrong_hash
            ),
            "expected ParentHash mismatch, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 4. Changed transaction attachment (1-byte flip -> InvalidAttachment) and dropped attachment (AttachmentHashes).
    {
        let mut mutated = batch.clone();
        mutated[0].attachments[0].bytes[0] ^= 0x01;
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&mutated), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::InvalidAttachment(_))
            ),
            "expected InvalidAttachment on mutated tx bytes, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);

        let mut dropped_att = batch.clone();
        dropped_att[0].attachments.clear();
        let err2 = engine
            .apply_verified_client_blocks(&encode_clients(&dropped_att), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err2,
                ClientBlockSyncError::BatchVerification(ClientBatchError::AttachmentHashes)
            ),
            "expected AttachmentHashes on dropped attachment, got {err2:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 5. Missing CommitProof on final block AND unexpected CommitProof on non-final block.
    {
        let mut no_proof = batch.clone();
        no_proof[2].block.commit_proof = None;
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&no_proof), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::MissingCommitProof)
            ),
            "expected MissingCommitProof, got {err:?}"
        );

        let mut early_proof = batch.clone();
        early_proof[0].block.commit_proof = batch[2].block.commit_proof.clone();
        let err2 = engine
            .apply_verified_client_blocks(&encode_clients(&early_proof), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err2,
                ClientBlockSyncError::BatchVerification(ClientBatchError::UnexpectedCommitProof)
            ),
            "expected UnexpectedCommitProof on single-batch verify, got {err2:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 6. CommitProof wrong round / wrong parent hash / wrong commit QC hash.
    {
        let mut bad_cp_hash = batch.clone();
        let proof = bad_cp_hash[2].block.commit_proof.as_mut().unwrap();
        let wrong_child_hash = [0xaa; 32];
        proof.quorum_certificate = cluster.make_qc(4, 3, 0, wrong_child_hash, &[0, 1, 2]);
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&bad_cp_hash), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::BatchVerification(ClientBatchError::CommitProof(
                    Decision::BlockDigestMismatch
                ))
            ),
            "expected CommitProof BlockDigestMismatch, got {err:?}"
        );
        assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
    }

    // 7. Hardfork pair mismatch (`cert.pair != ctx.pair`).
    {
        let foreign_cluster =
            TestCluster::with_stakes(&[(0x11, 25), (0x22, 25), (0x33, 25), (0x44, 25)], [99, 0], 0.6);
        let foreign_qc = foreign_cluster.make_qc(1, 0, 0, [0x77; 32], &[0, 1, 2]);
        // cert.pair = [99, 0] > ctx.pair = [1, 0] with valid quorum -> Diverges!
        let err = verify_wire_qc(&foreign_qc, &consensus.context, &consensus.history).unwrap_err();
        assert!(
            matches!(
                err,
                ClientBlockSyncError::QcRejected(CertOutput::Diverges { .. })
            ),
            "valid QC for higher hardfork must report Diverges, got {err:?}"
        );
        // Lower hardfork pair [0, 0] < [1, 0] -> Mismatch (tag 0x00).
        let old_cluster =
            TestCluster::with_stakes(&[(0x11, 25), (0x22, 25), (0x33, 25), (0x44, 25)], [0, 0], 0.6);
        let old_qc = old_cluster.make_qc(1, 0, 0, [0x77; 32], &[0, 1, 2]);
        let err2 = verify_wire_qc(&old_qc, &consensus.context, &consensus.history).unwrap_err();
        assert!(
            matches!(
                err2,
                ClientBlockSyncError::QcRejected(CertOutput::Mismatch { .. })
            ),
            "older hardfork QC must report Mismatch, got {err2:?}"
        );
    }

    // 8. Cross-batch parent digest discontinuity: apply valid batch 1 (rounds 1..=3),
    //    then reject batch 2 that links to round 3 with a DIFFERENT block digest!
    {
        engine
            .apply_verified_client_blocks(&encode_clients(&batch), TEST_LIMIT, &consensus)
            .expect("apply valid batch 1");
        let after_root = engine.abci_state_root();
        let forged_qc3 = cluster.make_qc(3, 2, 0, [0xfe; 32], &[0, 1, 2]);
        let (forked_batch2, _) = cluster.build_qc_chain(forged_qc3, vec![vec![]], &[0, 1, 2]);
        let err = engine
            .apply_verified_client_blocks(&encode_clients(&forked_batch2), TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(err, ClientBlockSyncError::ParentDigestMismatch { .. }),
            "expected cross-batch ParentDigestMismatch, got {err:?}"
        );
        assert_engine_unchanged(&engine, 3, 3, 3, after_root, 3);
    }
}

#[test]
fn negative_controls_corrupt_payload_and_no_fallback_to_unsigned_local_blocks() {
    let dir = TempDir::new("neg-corrupt");
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    let init_root = engine.abci_state_root();

    let (batch, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"payload".to_vec()]],
        &[0, 1, 2],
    );
    let valid_wire = encode_clients(&batch);

    // 1. Truncations at various offsets fail decode.
    for cut in [0, 1, 2, 3, 10, valid_wire.len() / 2, valid_wire.len() - 1] {
        let err = engine
            .apply_verified_client_blocks(&valid_wire[..cut], TEST_LIMIT, &consensus)
            .unwrap_err();
        assert!(
            matches!(err, ClientBlockSyncError::Decode(_)),
            "truncation at {cut} must fail Decode, got {err:?}"
        );
    }

    // 2. Trailing garbage appended to valid wire payload -> TrailingBytes.
    let mut trailing = valid_wire.clone();
    trailing.push(0xde);
    trailing.push(0xad);
    assert!(matches!(
        engine.apply_verified_client_blocks(&trailing, TEST_LIMIT, &consensus),
        Err(ClientBlockSyncError::TrailingBytes { remaining: 2 })
    ));

    // 3. Invalid outer tag / Result tag / random garbage / budget exceeded.
    assert!(matches!(
        engine.apply_verified_client_blocks(&[2, 0, 0], TEST_LIMIT, &consensus),
        Err(ClientBlockSyncError::Decode(_))
    ));
    assert!(matches!(
        engine.apply_verified_client_blocks(&[0, 2, 0], TEST_LIMIT, &consensus),
        Err(ClientBlockSyncError::Decode(_))
    ));
    assert!(matches!(
        engine.apply_verified_client_blocks(&[0xff; 64], TEST_LIMIT, &consensus),
        Err(ClientBlockSyncError::Decode(_))
    ));
    assert!(matches!(
        engine.apply_verified_client_blocks(&valid_wire, 16, &consensus),
        Err(ClientBlockSyncError::Decode(_))
    ));

    // 4. Unsigned local `NodeBlock` bytes MUST be rejected by both `QcConsensusHook`
    //    and `apply_verified_client_blocks` (ZERO silent fallback).
    let local_block = NodeBlock {
        height: 1,
        round: 1,
        proposer_id: 0,
        tx_payload: b"unsigned-local".to_vec(),
        evm_kvs_writes: Vec::new(),
    };
    let local_bytes = encode_to_vec(&local_block, standard()).unwrap();
    let hook = QcConsensusHook::new(Arc::new(Mutex::new(cluster.execution())));
    assert!(
        hook.verify_client_block_batch(1, &[ByteVec(local_bytes.clone())])
            .is_err(),
        "QcConsensusHook must never accept unsigned local NodeBlock"
    );
    assert!(
        engine
            .apply_verified_client_blocks(&local_bytes, TEST_LIMIT, &consensus)
            .is_err(),
        "apply_verified_client_blocks must never accept unsigned local NodeBlock"
    );

    assert_engine_unchanged(&engine, 0, 0, 0, init_root, 0);
}

fn spawn_hostile_qc_peer(
    claim_height: u64,
    claim_round: u64,
    claim_root: [u8; 32],
    raw_client_blocks_reply: Vec<u8>,
) -> ClientBlocksPeer {
    let gossip_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let abci_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V4(gossip_rpc) = gossip_listener.local_addr().unwrap() else {
        unreachable!()
    };
    let SocketAddr::V4(abci_stream) = abci_listener.local_addr().unwrap() else {
        unreachable!()
    };
    thread::spawn(move || {
        for stream in abci_listener.incoming().flatten() {
            let Ok(mut framed) = FramedTcpStream::new(stream, 1 << 20, 1 << 20) else {
                continue;
            };
            let _: Result<AbciStreamGreeting, _> = framed.recv_limited_bincode(4096);
            let _ = framed.send_bincode(AbciStreamGreeting::Kind0 {
                blob: ByteVec(claim_root.to_vec()),
                height: claim_height,
                hash: Box::new(GreetingHash::Signatures {
                    first: claim_root,
                    left: Vec::new(),
                    right: Vec::new(),
                    last: claim_root,
                }),
            });
        }
    });
    thread::spawn(move || {
        for stream in gossip_listener.incoming().flatten() {
            let Ok(mut framed) = FramedTcpStream::new(stream, 1 << 20, 1 << 20) else {
                continue;
            };
            let Ok(req) = framed.recv_limited_bincode::<GossipRpcRequest>(4096) else {
                continue;
            };
            match req {
                GossipRpcRequest::Status => {
                    let _ = framed.send_bincode(GossipRpcResponse::GossipStatus(Some(
                        GossipStatus {
                            hardfork_height: 0,
                            latest_height: claim_height,
                            hardfork: Hardfork {
                                version: 115,
                                round: claim_round,
                            },
                            latest_consensus_round: Some(claim_round),
                        },
                    )));
                }
                GossipRpcRequest::Peers => {
                    let _ = framed.send_bincode(GossipRpcResponse::Peers(Vec::new()));
                }
                GossipRpcRequest::ClientBlocks { .. } => {
                    let _ = framed.send_bytes(&raw_client_blocks_reply, None, None);
                }
            }
        }
    });
    ClientBlocksPeer {
        gossip_rpc,
        abci_stream,
    }
}

fn spawn_garbage_frame_peer(claim_height: u64, claim_round: u64, claim_root: [u8; 32]) -> ClientBlocksPeer {
    let gossip_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let abci_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V4(gossip_rpc) = gossip_listener.local_addr().unwrap() else {
        unreachable!()
    };
    let SocketAddr::V4(abci_stream) = abci_listener.local_addr().unwrap() else {
        unreachable!()
    };
    thread::spawn(move || {
        for stream in abci_listener.incoming().flatten() {
            let Ok(mut framed) = FramedTcpStream::new(stream, 1 << 20, 1 << 20) else {
                continue;
            };
            let _: Result<AbciStreamGreeting, _> = framed.recv_limited_bincode(4096);
            let _ = framed.send_bincode(AbciStreamGreeting::Kind0 {
                blob: ByteVec(claim_root.to_vec()),
                height: claim_height,
                hash: Box::new(GreetingHash::Signatures {
                    first: claim_root,
                    left: Vec::new(),
                    right: Vec::new(),
                    last: claim_root,
                }),
            });
        }
    });
    thread::spawn(move || {
        for mut stream in gossip_listener.incoming().flatten() {
            let Ok(mut framed) = FramedTcpStream::new(stream.try_clone().unwrap(), 1 << 20, 1 << 20) else {
                continue;
            };
            let Ok(req) = framed.recv_limited_bincode::<GossipRpcRequest>(4096) else {
                continue;
            };
            if matches!(req, GossipRpcRequest::Status) {
                let _ = framed.send_bincode(GossipRpcResponse::GossipStatus(Some(GossipStatus {
                    hardfork_height: 0,
                    latest_height: claim_height,
                    hardfork: Hardfork {
                        version: 115,
                        round: claim_round,
                    },
                    latest_consensus_round: Some(claim_round),
                })));
            } else {
                let _ = stream.write_all(b"\x00\x00\x00\x04\x00junk");
            }
        }
    });
    ClientBlocksPeer {
        gossip_rpc,
        abci_stream,
    }
}

#[test]
fn loopback_qc_follower_refuses_hostile_peers_and_syncs_from_honest_peer() {
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();

    // Build honest seed at height 2 / round 2.
    let seed_dir = TempDir::new("hostile-seed");
    let mut seed = NodeEngine::open_or_restore(ChainName::Testnet, &seed_dir.0).unwrap();
    let (honest_batch, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"honest-1".to_vec()], vec![b"honest-2".to_vec()]],
        &[0, 1, 2],
    );
    seed.apply_verified_client_blocks(&encode_clients(&honest_batch), TEST_LIMIT, &consensus)
        .unwrap();
    let honest_root = seed.abci_state_root();
    let shared_seed = Arc::new(RwLock::new(seed));
    let honest_server = ClientBlocksServer::bind(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &shared_seed,
    )
    .unwrap();

    // Hostile peer 1: forged signature in CommitProof QC.
    let mut bad_sig_batch = honest_batch.clone();
    bad_sig_batch[1]
        .block
        .commit_proof
        .as_mut()
        .unwrap()
        .quorum_certificate
        .votes[0]
        .signature
        .limbs[0] ^= 0x01;
    let peer_bad_sig = spawn_hostile_qc_peer(2, 2, honest_root, encode_clients(&bad_sig_batch));

    // Hostile peer 2: sub-quorum missing voter (2-of-4).
    let (sub_quorum_batch, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"sub-1".to_vec()], vec![b"sub-2".to_vec()]],
        &[0, 1],
    );
    let peer_sub_quorum =
        spawn_hostile_qc_peer(2, 2, honest_root, encode_clients(&sub_quorum_batch));

    // Hostile peer 3: duplicate voter stuffing [V0, V1, V0].
    let (dup_batch, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"dup-1".to_vec()], vec![b"dup-2".to_vec()]],
        &[0, 1, 0],
    );
    let peer_dup_voter = spawn_hostile_qc_peer(2, 2, honest_root, encode_clients(&dup_batch));

    // Hostile peer 4: skipped height (serves only round 2 when follower is at 0).
    let peer_skipped = spawn_hostile_qc_peer(2, 2, honest_root, encode_clients(&honest_batch[1..]));

    // Hostile peer 5: corrupt wire payload.
    let peer_corrupt = spawn_garbage_frame_peer(2, 2, honest_root);

    // Hostile peer 6: huge inflated target_round (1_000_000_000) returning empty `Ok(vec![])`
    // chunks `[0, 0, 0]` — must be refused after <= 2 chunks without hanging.
    let peer_empty_amplification = spawn_hostile_qc_peer(5, 1_000_000_000, honest_root, vec![0, 0, 0]);

    // Hostile peer 7: impossible height advance exceeding round advance (delta_h=5 > delta_r=2).
    let peer_impossible_height =
        spawn_hostile_qc_peer(5, 2, honest_root, encode_clients(&honest_batch));

    // Hostile peer 8: advances round without advancing height (target_height=0 <= own_height=0).
    let peer_stalled_height =
        spawn_hostile_qc_peer(0, 2, honest_root, encode_clients(&honest_batch));

    let follower_dir = TempDir::new("hostile-follower");
    let follower_engine = Arc::new(RwLock::new(
        NodeEngine::open_or_restore(ChainName::Testnet, &follower_dir.0).unwrap(),
    ));
    let init_root = follower_engine.read().unwrap().abci_state_root();
    let shared_consensus = Arc::new(Mutex::new(cluster.execution()));

    // First poll ONLY the 8 hostile peers — verify every single one is refused promptly and state is untouched!
    let hostile_peers = vec![
        peer_bad_sig,
        peer_sub_quorum,
        peer_dup_voter,
        peer_skipped,
        peer_corrupt,
        peer_empty_amplification,
        peer_impossible_height,
        peer_stalled_height,
    ];
    let mut hostile_follower = QcFollower::new(
        Arc::clone(&follower_engine),
        Arc::clone(&shared_consensus),
        hostile_peers.clone(),
    );
    let started = std::time::Instant::now();
    hostile_follower.poll().expect("hostile poll must not error");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "hostile peer with target_round=1_000_000_000 must be refused promptly, took {:?}",
        started.elapsed()
    );
    for peer in &hostile_peers {
        let state = hostile_follower.reported_states().get(peer).unwrap();
        assert!(
            state.starts_with("refused:"),
            "expected hostile peer {peer:?} to be refused, got {state:?}"
        );
    }
    assert!(
        hostile_follower
            .reported_states()
            .get(&peer_empty_amplification)
            .unwrap()
            .contains("consecutive empty"),
        "expected consecutive-empty-chunks refusal for amplification peer"
    );
    assert!(
        hostile_follower
            .reported_states()
            .get(&peer_impossible_height)
            .unwrap()
            .contains("impossible peer claim"),
        "expected impossible-claim refusal for delta_height > delta_round peer"
    );
    {
        let eng = follower_engine.read().unwrap();
        assert_engine_unchanged(&eng, 0, 0, 0, init_root, 0);
    }

    // Now poll with all 8 hostile peers followed by the honest peer -> follower syncs cleanly!
    let mut mixed_peers = hostile_peers;
    mixed_peers.push(honest_server.peer());
    let mut follower = QcFollower::new(
        Arc::clone(&follower_engine),
        shared_consensus,
        mixed_peers,
    );
    follower.poll().expect("mixed poll must succeed");
    assert_eq!(
        follower
            .reported_states()
            .get(&honest_server.peer())
            .map(String::as_str),
        Some("in sync")
    );
    {
        let eng = follower_engine.read().unwrap();
        assert_eq!(eng.latest_height(), 2);
        assert_eq!(eng.latest_round(), 2);
        assert_eq!(eng.committed_round(), 2);
        assert_eq!(eng.abci_state_root(), honest_root);
    }
    drop(honest_server);
}

#[test]
fn post_checkpoint_restart_commit_progression_hardfork_restore_and_fork_rejection() {
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();

    let dir = TempDir::new("restart-commit");
    let (batch1, qc3) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"r1".to_vec()], vec![b"r2".to_vec()], vec![b"r3".to_vec()]],
        &[0, 1, 2],
    );
    let (batch2, qc5) = cluster.build_qc_chain(
        qc3,
        vec![vec![b"r4".to_vec()], vec![b"r5".to_vec()]],
        &[0, 1, 3],
    );
    let (batch3, _) = cluster.build_qc_chain(
        qc5.clone(),
        vec![vec![b"r6".to_vec()], vec![b"r7".to_vec()]],
        &[1, 2, 3],
    );

    let saved_digest;
    let saved_root;
    {
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
        // seed_verified_tip must reject round 0 (genesis).
        assert!(engine.seed_verified_tip(0, [0xaa; 32]).is_err());

        engine
            .apply_verified_client_blocks(&encode_clients(&batch1), TEST_LIMIT, &consensus)
            .unwrap();
        engine
            .apply_verified_client_blocks(&encode_clients(&batch2), TEST_LIMIT, &consensus)
            .unwrap();
        assert_eq!(engine.committed_round(), 5);
        saved_digest = engine.last_verified_block_digest().unwrap();
        saved_root = engine.abci_state_root();
        engine.persist_checkpoint().unwrap();
    }

    // Reopen from checkpoint: verify tip digest restored, forked post-restart batch
    // is rejected, and canonical post-restart batch advances committed_round 5 -> 7!
    let mut restored = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
    assert_eq!(restored.restored_from_checkpoint(), Some(5));
    assert_eq!(restored.latest_height(), 5);
    assert_eq!(restored.latest_round(), 5);
    assert_eq!(restored.committed_round(), 5);
    assert_eq!(restored.last_verified_block_digest(), Some(saved_digest));

    let fork_qc5 = cluster.make_qc(5, 4, 0, [0xde; 32], &[0, 1, 2]);
    let (fork_batch, _) = cluster.build_qc_chain(
        fork_qc5,
        vec![vec![b"fork-6".to_vec()], vec![b"fork-7".to_vec()]],
        &[0, 1, 2],
    );
    let fork_err = restored
        .apply_verified_client_blocks(&encode_clients(&fork_batch), TEST_LIMIT, &consensus)
        .unwrap_err();
    assert!(
        matches!(
            fork_err,
            ClientBlockSyncError::ParentDigestMismatch { expected, found }
            if expected == saved_digest && found == [0xde; 32]
        ),
        "post-restart fork must fail with ParentDigestMismatch, got {fork_err:?}"
    );
    assert_engine_unchanged(&restored, 5, 5, 5, saved_root, 5);

    let summary3 = restored
        .apply_verified_client_blocks(&encode_clients(&batch3), TEST_LIMIT, &consensus)
        .expect("canonical post-restart batch must apply and advance committed_round");
    assert_eq!(summary3.blocks_applied, 2);
    assert_eq!(summary3.start_round, 6);
    assert_eq!(summary3.end_round, 7);
    assert_eq!(summary3.committed_round, 7);
    assert_eq!(restored.latest_height(), 7);
    assert_eq!(restored.latest_round(), 7);
    assert_eq!(restored.committed_round(), 7);

    // Non-zero hardfork genesis checkpoint restore: committed_round must advance 50 -> 52.
    let hf_cluster = TestCluster::with_stakes(
        &[(0x11, 25), (0x22, 25), (0x33, 25), (0x44, 25)],
        [1, 50],
        0.6,
    );
    let hf_consensus = hf_cluster.execution();
    let hf_dir = TempDir::new("restart-hardfork-50");
    {
        let mut hf_engine = NodeEngine::open_or_restore(ChainName::Testnet, &hf_dir.0).unwrap();
        hf_engine.initialize_hardfork_round(50).unwrap();
        hf_engine.persist_checkpoint().unwrap();
    }
    let mut hf_restored = NodeEngine::open_or_restore(ChainName::Testnet, &hf_dir.0).unwrap();
    assert_eq!(hf_restored.latest_height(), 0);
    assert_eq!(hf_restored.latest_round(), 50);
    assert_eq!(hf_restored.committed_round(), 50);
    let (hf_batch, _) = hf_cluster.build_qc_chain(
        hf_cluster.genesis_qc(),
        vec![vec![b"hf-51".to_vec()], vec![b"hf-52".to_vec()]],
        &[0, 1, 2],
    );
    let hf_summary = hf_restored
        .apply_verified_client_blocks(&encode_clients(&hf_batch), TEST_LIMIT, &hf_consensus)
        .expect("post-restore hardfork genesis batch must advance committed_round");
    assert_eq!(hf_summary.start_round, 51);
    assert_eq!(hf_summary.end_round, 52);
    assert_eq!(hf_summary.committed_round, 52);
    assert_eq!(hf_restored.committed_round(), 52);
}

#[test]
fn negative_controls_0x5a81650_commit_proof_round_and_stake_history_bounds() {
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();

    // 1. `proof.quorum_certificate.fields[4] > expected_parent_round`
    //    (expected_parent_round = 0, CommitProof carries valid signatures with fields[4] = 1).
    let dir1 = TempDir::new("nv-bound-1");
    let mut engine1 = NodeEngine::open_or_restore(ChainName::Testnet, &dir1.0).unwrap();
    let init_root1 = engine1.abci_state_root();
    let mut blk1 = cluster.build_block(
        Parent::QuorumCertificate(cluster.genesis_qc()),
        1,
        0,
        vec![b"future-committed-round".to_vec()],
    );
    cluster.attach_commit_proof(&mut blk1, 1, 0, 1, &[0, 1, 2]);
    let err1 = engine1
        .apply_verified_client_blocks(&encode_clients(&[blk1]), TEST_LIMIT, &consensus)
        .unwrap_err();
    assert!(
        matches!(
            err1,
            ClientBlockSyncError::BatchVerification(ClientBatchError::CommitProof(
                Decision::BlockDigestMismatch
            ))
        ),
        "CommitProof fields[4] > expected_parent_round must reject with BlockDigestMismatch, got {err1:?}"
    );
    assert_engine_unchanged(&engine1, 0, 0, 0, init_root1, 0);

    // 2. `proof.quorum_certificate.fields[4] >= final_until`
    //    (`history.base = 0`, `history.execution = 0` => `final_until = 2000`;
    //    `expected_parent_round = 2500`, so `fields[4] = 2000 <= 2500` passes bound #1
    //    and MUST fail closed on stake-history readiness bound #2).
    let dir2 = TempDir::new("nv-bound-2");
    let mut engine2 = NodeEngine::open_or_restore(ChainName::Testnet, &dir2.0).unwrap();
    let tip_hash = [0x55; 32];
    engine2.initialize_hardfork_round(2500).unwrap();
    engine2.seed_verified_tip(2500, tip_hash).unwrap();
    let init_root2 = engine2.abci_state_root();

    let parent_qc = cluster.make_qc(2500, 2499, 0, tip_hash, &[0, 1, 2]);
    let mut blk_unready = cluster.build_block(
        Parent::QuorumCertificate(parent_qc.clone()),
        2501,
        0,
        vec![b"unready-stake-window".to_vec()],
    );
    cluster.attach_commit_proof(&mut blk_unready, 2501, 2500, 2000, &[0, 1, 2]);
    let err2 = engine2
        .apply_verified_client_blocks(&encode_clients(&[blk_unready]), TEST_LIMIT, &consensus)
        .unwrap_err();
    assert!(
        matches!(
            err2,
            ClientBlockSyncError::CommitProofStakeHistoryUnavailable {
                committed_round: 2000,
                final_until: 2000,
            }
        ),
        "CommitProof fields[4] >= final_until must fail closed, got {err2:?}"
    );
    assert_engine_unchanged(&engine2, 0, 2500, 2500, init_root2, 0);

    // Positive boundary control: fields[4] = 1999 (< final_until = 2000 and <= 2500) succeeds.
    let mut blk_ready = cluster.build_block(
        Parent::QuorumCertificate(parent_qc),
        2501,
        0,
        vec![b"ready-stake-window".to_vec()],
    );
    cluster.attach_commit_proof(&mut blk_ready, 2501, 2500, 1999, &[0, 1, 2]);
    let ok = engine2
        .apply_verified_client_blocks(&encode_clients(&[blk_ready]), TEST_LIMIT, &consensus)
        .expect("CommitProof fields[4] = final_until - 1 must succeed");
    assert_eq!(ok.end_round, 2501);
    assert_eq!(ok.committed_round, 2501);
}

#[test]
fn direct_gossip_decode_stream_apply_tc_sink_sync_and_direct_voter_canonicalization() {
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();

    let (batch1, qc3) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"s1".to_vec()], vec![b"s2".to_vec()], vec![b"s3".to_vec()]],
        &[0, 1, 2],
    );
    let (batch2, qc5) = cluster.build_qc_chain(
        qc3,
        vec![vec![b"s4".to_vec()], vec![b"s5".to_vec()]],
        &[0, 2, 3],
    );

    // 1. Direct `hl_node::gossip::decode_and_verify_client_blocks` positive & negative controls.
    let wire1 = encode_clients(&batch1);
    let decoded1 =
        hl_node::gossip::decode_and_verify_client_blocks(&wire1, TEST_LIMIT, 0, &consensus)
            .expect("gossip::decode_and_verify_client_blocks must accept valid wire batch");
    assert_eq!(decoded1.len(), 3);
    assert_eq!(decoded1, batch1);

    let mut bad_batch1 = batch1.clone();
    bad_batch1[2].block.signature.limbs[0] ^= 0x80;
    assert!(
        hl_node::gossip::decode_and_verify_client_blocks(
            &encode_clients(&bad_batch1),
            TEST_LIMIT,
            0,
            &consensus,
        )
        .is_err()
    );

    // 2. Direct `NodeEngine::apply_verified_client_stream` on a single wire reply
    //    containing TWO CommitProof-terminated batches (rounds 1..=3 and 4..=5).
    let mut combined = batch1.clone();
    combined.extend(batch2.clone());
    let stream_dir = TempDir::new("direct-stream");
    let mut stream_engine = NodeEngine::open_or_restore(ChainName::Testnet, &stream_dir.0).unwrap();
    let stream_summary = stream_engine
        .apply_verified_client_stream(&encode_clients(&combined), TEST_LIMIT, &consensus)
        .expect("apply_verified_client_stream must verify and apply multi-commit wire stream");
    assert_eq!(stream_summary.blocks_applied, 5);
    assert_eq!(stream_summary.start_round, 1);
    assert_eq!(stream_summary.end_round, 5);
    assert_eq!(stream_summary.committed_round, 5);

    // 3. TC round-skip batch (round 5 -> round 8 via Parent::Timeout) through
    //    `StrictConsensusHook::with_quorum_verifier` (`QcConsensusHook`) +
    //    `VerifiedClientBlockSink` + `node_runtime::peer_sync::sync_client_blocks`.
    let tc_votes: Vec<TimeoutVote> = [0, 1, 3]
        .iter()
        .map(|&idx| cluster.validators[idx].sign_timeout(cluster.pair, 7, 5))
        .collect();
    let mut tc_client = cluster.build_block(
        Parent::Timeout {
            certificate: TimeoutCertificate {
                quorum_certificate: qc5,
                field: 7,
                votes: tc_votes,
            },
            quorum_certificate: None,
        },
        8,
        0,
        vec![b"tc-via-sink-round-8".to_vec()],
    );
    cluster.attach_commit_proof(&mut tc_client, 8, 5, 0, &[0, 1, 3]);

    let mut store = MemoryBlockStore::new();
    store.insert_existing(6, encode_single_client_wire(&tc_client).unwrap());
    let listener = net_utils::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let srv = thread::spawn(move || serve_one_gossip_rpc(&listener, &[], &store, None).unwrap());
    let hook = StrictConsensusHook::with_quorum_verifier(Arc::new(Mutex::new(cluster.execution())));
    let mut sink = VerifiedClientBlockSink::new(&mut stream_engine, &consensus);
    let synced = sync_client_blocks(addr, 6, 6, &hook, &mut sink)
        .expect("TC round-skip block must pass both QcConsensusHook and VerifiedClientBlockSink");
    srv.join().unwrap();
    assert_eq!(synced, 1);
    assert_eq!(sink.pending_len(), 0);
    assert_eq!(stream_engine.latest_height(), 6);
    assert_eq!(stream_engine.latest_round(), 8);
    assert_eq!(stream_engine.committed_round(), 8);

    // 4. Direct `apply_verified_clients` canonicalizes valid duplicate voter rows
    //    before storing in `engine.verified_clients()`.
    let canon_dir = TempDir::new("direct-canon");
    let mut canon_engine = NodeEngine::open_or_restore(ChainName::Testnet, &canon_dir.0).unwrap();
    let mut dup_valid_batch = batch1;
    let extra_valid_vote = dup_valid_batch[1].block.header.parent.clone();
    if let Parent::QuorumCertificate(qc) = &mut dup_valid_batch[1].block.header.parent {
        if let Parent::QuorumCertificate(src_qc) = extra_valid_vote {
            qc.votes.push(src_qc.votes[0]);
        }
        assert_eq!(qc.votes.len(), 4);
    }
    canon_engine
        .apply_verified_clients(dup_valid_batch, &consensus)
        .expect("valid quorum with duplicate valid voter row must normalize and verify");
    let stored_round2 = canon_engine.verified_clients().get(&2).unwrap();
    let Parent::QuorumCertificate(stored_qc) = &stored_round2.block.header.parent else {
        unreachable!()
    };
    assert_eq!(
        stored_qc.votes.len(),
        3,
        "retained Client must have normalized deduplicated QC voter rows"
    );
}

fn sign_l1_action_for_bundle<'a>(
    signer: &TestValidator,
    chain: ChainSelector,
    action: &'a [u8],
    nonce: u64,
    vault_address: Option<[u8; 20]>,
    is_frontend: bool,
    expires_after: Option<u64>,
) -> SignedAction<'a> {
    let mut sa = SignedAction {
        signature: [0u8; 65],
        vault_address,
        action,
        is_frontend,
        nonce,
        expires_after,
    };
    let parsed = NamedAction::parse(action).expect("valid NamedAction msgpack");
    let digest = parsed
        .signing_digest(&sa.context(chain), None)
        .expect("signing digest");
    let wire_sig = signer.sign_digest_wire(&digest);
    sa.signature = wire_sig_to_consensus(&wire_sig);
    sa
}

fn seed_resting_perp_order(engine: &mut NodeEngine, user: [u8; 20], oid: u64) {
    engine.perps_mut().markets.push(PerpMarket {
        name: "BTC".to_owned(),
        sz_decimals: 2,
        margin_table: 50,
        oracle_px: 100,
        mark_px: 100,
    });
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    let mut risk = UnboundedRiskOracle::default();
    engine
        .books_mut()
        .insert_order(
            0,
            InsertOrderRequest {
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
            },
            &mut risk,
            &mut NoopOverflowSink,
        )
        .expect("seed resting order");
}

#[test]
fn real_signed_action_bundle_sync_execution_restart_and_relay() {
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();
    let broadcaster = TestValidator::from_seed(0x55, 10);
    let trader = TestValidator::from_seed(0x66, 10);
    let curve = verification_primitives().curve;

    // 1. Direct round-trip of `#115` `SignedActionBundle` (`0x36abb10`) including empty padded bundle.
    let empty_bundle = encode_signed_action_bundle(&[], 99, |digest| {
        wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest))
    })
    .expect("encode empty #115 SignedActionBundle");
    assert!(empty_bundle.len() >= MIN_SIGNED_ACTION_BUNDLE_BYTES);
    let decoded_empty = decode_signed_action_bundle(&empty_bundle, &curve)
        .expect("decode empty #115 SignedActionBundle");
    assert_eq!(decoded_empty.broadcaster, broadcaster.address);
    assert_eq!(decoded_empty.broadcaster_nonce, 99);
    assert!(decoded_empty.actions.is_empty());

    // Build real #115 MessagePack actions (NO local `HLNACT01` prefix!).
    let cancel_bytes = OrderAction::Cancel {
        cancels: vec![Cancel { asset: 0, oid: 77 }],
        f: false,
    }
    .encode(ContainerMode::Map)
    .expect("encode cancel");
    let block1_time_ms = ((BASE_UNIX_SECS + 1) as u64) * 1_000;
    let cancel_sa = sign_l1_action_for_bundle(
        &trader,
        ChainSelector::Testnet,
        &cancel_bytes,
        block1_time_ms,
        None,
        true,
        Some(block1_time_ms + 60_000),
    );
    let bundle1 = encode_signed_action_bundle(&[cancel_sa], 1001, |digest| {
        wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest))
    })
    .expect("encode bundle1");
    assert!(!bundle1.starts_with(b"HLNACT01"));
    let decoded1 = decode_signed_action_bundle(&bundle1, &curve).expect("decode bundle1");
    assert_eq!(decoded1.broadcaster, broadcaster.address);
    assert_eq!(decoded1.broadcaster_nonce, 1001);
    assert_eq!(decoded1.actions, vec![cancel_sa]);

    let display_bytes = L1Action::SetDisplayName {
        display_name: "alice115",
    }
    .encode(ContainerMode::Map)
    .expect("encode setDisplayName");
    let noop_bytes = b"\x81\xa4type\xa4noop".to_vec();
    let block2_time_ms = ((BASE_UNIX_SECS + 2) as u64) * 1_000;
    let display_sa = sign_l1_action_for_bundle(
        &trader,
        ChainSelector::Testnet,
        &display_bytes,
        block2_time_ms + 1,
        None,
        false,
        None,
    );
    let noop_sa = sign_l1_action_for_bundle(
        &trader,
        ChainSelector::Testnet,
        &noop_bytes,
        block2_time_ms + 2,
        None,
        false,
        None,
    );
    let bundle2 = encode_signed_action_bundle(&[display_sa, noop_sa], 1002, |digest| {
        wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest))
    })
    .expect("encode bundle2");

    // 2. Build QC-certified 2-block chain carrying ONLY real #115 SignedActionBundle attachments.
    let (batch, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![bundle1], vec![bundle2]],
        &[0, 1, 2],
    );

    // Prepare seed, follower 1, and follower 2 with the same initial resting order.
    let seed_dir = TempDir::new("bundle-seed");
    let mut seed = NodeEngine::open_or_restore(ChainName::Testnet, &seed_dir.0).unwrap();
    seed_resting_perp_order(&mut seed, trader.address, 77);
    seed.persist_checkpoint().unwrap();

    let f1_dir = TempDir::new("bundle-f1");
    let mut f1 = NodeEngine::open_or_restore(ChainName::Testnet, &f1_dir.0).unwrap();
    seed_resting_perp_order(&mut f1, trader.address, 77);
    f1.persist_checkpoint().unwrap();

    let f2_dir = TempDir::new("bundle-f2");
    let mut f2 = NodeEngine::open_or_restore(ChainName::Testnet, &f2_dir.0).unwrap();
    seed_resting_perp_order(&mut f2, trader.address, 77);
    f2.persist_checkpoint().unwrap();

    // Seed verifies and executes the real #115 SignedActionBundle blocks.
    let summary = seed
        .apply_verified_client_blocks(&encode_clients(&batch), TEST_LIMIT, &consensus)
        .expect("seed applies real SignedActionBundle blocks");
    assert_eq!(summary.blocks_applied, 2);
    assert_eq!(seed.open_orders_for_user(&trader.address).len(), 0, "cancel action must execute from #115 bundle");
    assert_eq!(seed.display_name(&trader.address).as_deref(), Some("alice115"));
    assert_eq!(
        seed.last_action_results(),
        &[ActionResult::Applied, ActionResult::Noop]
    );
    seed.persist_checkpoint().unwrap();
    let expected_root = seed.abci_state_root();
    let expected_digest = seed.last_verified_block_digest().unwrap();

    // 3. Follower 1 syncs over loopback TCP via ClientBlocksServer + QcFollower.
    let shared_seed = Arc::new(RwLock::new(seed));
    let seed_server = ClientBlocksServer::bind(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &shared_seed,
    )
    .expect("bind seed server");
    let shared_f1 = Arc::new(RwLock::new(f1));
    let mut qc_f1 = QcFollower::new(
        Arc::clone(&shared_f1),
        Arc::new(Mutex::new(cluster.execution())),
        vec![seed_server.peer()],
    );
    qc_f1.poll().expect("f1 poll");
    assert_eq!(
        qc_f1.reported_states().get(&seed_server.peer()).map(String::as_str),
        Some("in sync")
    );
    {
        let eng = shared_f1.read().unwrap();
        assert_eq!(eng.abci_state_root(), expected_root);
        assert_eq!(eng.open_orders_for_user(&trader.address).len(), 0);
        assert_eq!(eng.display_name(&trader.address).as_deref(), Some("alice115"));
        assert_eq!(eng.verified_clients().len(), 2);
    }
    drop(seed_server);
    drop(qc_f1);
    drop(shared_f1);
    drop(shared_seed);

    // 4. Restart Follower 1 from disk and verify `verified_clients.bin` restored,
    //    then serve Follower 2 directly from the RESTARTED Follower 1!
    let restored_f1 = NodeEngine::open_or_restore(ChainName::Testnet, &f1_dir.0).unwrap();
    assert_eq!(restored_f1.restored_from_checkpoint(), Some(2));
    assert_eq!(restored_f1.abci_state_root(), expected_root);
    assert_eq!(restored_f1.last_verified_block_digest(), Some(expected_digest));
    assert_eq!(restored_f1.open_orders_for_user(&trader.address).len(), 0);
    assert_eq!(restored_f1.display_name(&trader.address).as_deref(), Some("alice115"));
    assert_eq!(
        restored_f1.verified_clients().len(),
        2,
        "restarted node must retain verified #115 Client blocks to serve peers"
    );

    let shared_restored_f1 = Arc::new(RwLock::new(restored_f1));
    let f1_server = ClientBlocksServer::bind(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        &shared_restored_f1,
    )
    .expect("bind restarted f1 server");
    let shared_f2 = Arc::new(RwLock::new(f2));
    let mut qc_f2 = QcFollower::new(
        Arc::clone(&shared_f2),
        Arc::new(Mutex::new(cluster.execution())),
        vec![f1_server.peer()],
    );
    qc_f2.poll().expect("f2 poll from restarted f1");
    assert_eq!(
        qc_f2.reported_states().get(&f1_server.peer()).map(String::as_str),
        Some("in sync")
    );
    {
        let eng = shared_f2.read().unwrap();
        assert_eq!(eng.latest_height(), 2);
        assert_eq!(eng.latest_round(), 2);
        assert_eq!(eng.committed_round(), 2);
        assert_eq!(eng.abci_state_root(), expected_root);
        assert_eq!(eng.open_orders_for_user(&trader.address).len(), 0);
        assert_eq!(eng.display_name(&trader.address).as_deref(), Some("alice115"));
        assert_eq!(eng.verified_clients().len(), 2);
    }
    drop(f1_server);
}

#[test]
fn negative_controls_signed_action_bundle_and_verified_clients_persistence() {
    let cluster = TestCluster::four_equal();
    let consensus = cluster.execution();
    let broadcaster = TestValidator::from_seed(0x55, 10);
    let trader = TestValidator::from_seed(0x66, 10);

    let cancel_bytes = OrderAction::Cancel {
        cancels: vec![Cancel { asset: 0, oid: 88 }],
        f: false,
    }
    .encode(ContainerMode::Map)
    .expect("encode cancel");
    let block1_time_ms = ((BASE_UNIX_SECS + 1) as u64) * 1_000;
    let cancel_sa = sign_l1_action_for_bundle(
        &trader,
        ChainSelector::Testnet,
        &cancel_bytes,
        block1_time_ms,
        None,
        false,
        None,
    );

    // 1. Corrupted broadcaster signature inside SignedActionBundle (matching header hash):
    //    `0x36abb10` / `0x4fad390` drops the invalid bundle -> cancel does NOT execute.
    {
        let dir = TempDir::new("neg-broadcaster-sig");
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
        seed_resting_perp_order(&mut engine, trader.address, 88);
        let mut bad_bundle = encode_signed_action_bundle(&[cancel_sa], 1, |digest| {
            wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest))
        })
        .unwrap();
        // Flip recovery byte to invalid value 0x99 so `0x1536a90` rejects broadcaster recovery.
        *bad_bundle.last_mut().unwrap() = 29;
        let (batch, _) =
            cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![bad_bundle]], &[0, 1, 2]);
        engine
            .apply_verified_client_blocks(&encode_clients(&batch), TEST_LIMIT, &consensus)
            .expect("valid QC block with skipped bad bundle commits without executing action");
        assert_eq!(
            engine.open_orders_for_user(&trader.address).len(),
            1,
            "resting order must remain untouched when broadcaster sig fails 0x36abb10"
        );
    }

    // 2. Corrupted user signature inside a valid SignedActionBundle:
    //    broadcaster recovers, user action fails signer recovery -> order untouched.
    {
        let dir = TempDir::new("neg-user-sig");
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
        seed_resting_perp_order(&mut engine, trader.address, 88);
        let mut bad_user_sa = cancel_sa;
        bad_user_sa.signature[64] = 29;
        let bundle = encode_signed_action_bundle(&[bad_user_sa], 2, |digest| {
            wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest))
        })
        .unwrap();
        let (batch, _) =
            cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![bundle]], &[0, 1, 2]);
        engine
            .apply_verified_client_blocks(&encode_clients(&batch), TEST_LIMIT, &consensus)
            .unwrap();
        assert_eq!(
            engine.open_orders_for_user(&trader.address).len(),
            1,
            "resting order must remain untouched when inner user signature is invalid"
        );
        assert!(matches!(
            engine.last_action_results(),
            [ActionResult::Rejected(_)]
        ));
    }

    // 3. Corrupted / truncated `verified_clients.bin` on disk MUST fail closed on restore!
    let dir = TempDir::new("neg-verified-clients-disk");
    let bundle = encode_signed_action_bundle(&[cancel_sa], 3, |digest| {
        wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest))
    })
    .unwrap();
    let (batch, _) =
        cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![bundle]], &[0, 1, 2]);
    {
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap();
        seed_resting_perp_order(&mut engine, trader.address, 88);
        engine
            .apply_verified_client_blocks(&encode_clients(&batch), TEST_LIMIT, &consensus)
            .unwrap();
        engine.persist_checkpoint().unwrap();
    }
    let vc_path = dir.0.join("checkpoint").join("1").join("verified_clients.bin");
    let orig = fs::read(&vc_path).expect("verified_clients.bin must be written");
    assert!(!orig.is_empty());

    // 3a. Truncated `verified_clients.bin`.
    fs::write(&vc_path, &orig[..orig.len() - 1]).unwrap();
    assert!(
        NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).is_err(),
        "truncated verified_clients.bin must fail closed"
    );

    // 3b. Tampered attachment byte inside `verified_clients.bin` (valid wire decode, bad hash).
    let mut tampered_batch = batch.clone();
    tampered_batch[0].attachments[0].bytes[0] ^= 0x01;
    fs::write(&vc_path, encode_clients(&tampered_batch)).unwrap();
    assert!(
        NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).is_err(),
        "tampered attachment byte in verified_clients.bin must fail closed"
    );

    // 3c. Tampered header (mismatched digest vs evm_kvs) inside `verified_clients.bin`.
    let mut wrong_header_batch = batch;
    wrong_header_batch[0].block.header.address[0] ^= 0xff;
    fs::write(&vc_path, encode_clients(&wrong_header_batch)).unwrap();
    assert!(
        NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).is_err(),
        "tampered client header in verified_clients.bin must fail closed"
    );

    // Restoring original bytes succeeds again.
    fs::write(&vc_path, &orig).unwrap();
    let ok = NodeEngine::open_or_restore(ChainName::Testnet, &dir.0)
        .expect("unmodified verified_clients.bin must restore cleanly");
    assert_eq!(ok.verified_clients().len(), 1);
}
