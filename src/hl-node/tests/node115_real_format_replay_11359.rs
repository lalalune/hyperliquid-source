//! End-to-end real-format Node #115 synchronization, historical-voter QC
//! verification, 59/59 Exchange + 16/16 Locus + native RocksDB EvmState
//! state-root validation, persisted restart + loopback relay, and 5-control
//! negative replay suite (`#11359`, target Linux x86-64 node #115 SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Cancel, OrderAction};
use action_wire::user::{ContainerMode, L1Action, NamedAction, SignedAction};
use global_constants::ChainName;
use hl_node::client_block_sync::{
    ClientBlockSyncError, encode_client_blocks_reply, encode_signed_action_bundle,
    wire_sig_to_consensus,
};
use hl_node::engine::NodeEngine;
use hl_node::loopback_sync::{ClientBlocksServer, QcFollower};
use hl_node::node115_replay::{
    Node115ReplayError, Node115ReplaySession, diff_59_slots, inspect_node115_checkpoint,
};
use hl_node::perp_ledger::PerpMarket;
use node_runtime::peer_sync::{NvExecution, NvProposers};
use node115_abci::state::named_checkpoint::{CheckpointField, encode_named_checkpoint};
use node115_abci::state::state_file::read_state_file;
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_client_block_success::{Client, QuorumVote};
use node115_consensus::nested_certificate::history::{Rounds, StakeHistory};
use node115_consensus::nested_certificate::stake::{StakeMap, StakeSet};
use node115_consensus::{Context, verification_primitives};
use node115_db::db_home::{CheckpointMode, DbHome};
use node115_db::db_hub::DbKind;
use node115_db::rocks_db::RocksDbShard;
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use node115_rocksdb_checkpoint::{OwnedHome, checkpoint_evm, open_all};

mod qc_cluster;
use qc_cluster::{BASE_UNIX_SECS, TestCluster, TestValidator};

const TEST_LIMIT: u64 = 10_000_000;

const NAMED_RMP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-012-i11358-pair23-A-named-inputs/named.rmp"
);
const PERP_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-perp-checkpoint/populated-1.rmp"
);
const SPOT_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-spot-checkpoint/populated-2.rmp"
);
const BRIDGE2_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-bridge-checkpoint/populated-8.rmp"
);
const CSTAKING_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-stake-checkpoint/populated-10.rmp"
);
const HYPER_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-hyper-checkpoint/populated-31.rmp"
);
const V32_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-32.rmp"
);
const V39_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-vote-checkpoint/populated-39.rmp"
);
const DELAYER_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-timers-checkpoint/populated-41.rmp"
);
const CLS_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-clearing-checkpoint/locus-populated-1.rmp"
);
const SCL_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-spot-clearing-checkpoint/locus-populated-2.rmp"
);
const FTR_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-3.rmp"
);
const BLP_POP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-fees-checkpoint/populated-locus-8.rmp"
);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "hl115-replay-11359-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_command(mut cmd: Command) -> std::io::Result<()> {
    let status = cmd.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("command failed: {status}")))
    }
}

// --- Minimal MessagePack helpers for real #115 named checkpoint fixtures ---

fn mp_nil() -> Vec<u8> {
    vec![0xc0]
}
fn mp_bool(v: bool) -> Vec<u8> {
    vec![if v { 0xc3 } else { 0xc2 }]
}
fn mp_u64(v: u64) -> Vec<u8> {
    if v <= 127 {
        vec![v as u8]
    } else if v <= u8::MAX as u64 {
        vec![0xcc, v as u8]
    } else if v <= u16::MAX as u64 {
        let mut o = vec![0xcd];
        o.extend_from_slice(&(v as u16).to_be_bytes());
        o
    } else if v <= u32::MAX as u64 {
        let mut o = vec![0xce];
        o.extend_from_slice(&(v as u32).to_be_bytes());
        o
    } else {
        let mut o = vec![0xcf];
        o.extend_from_slice(&v.to_be_bytes());
        o
    }
}
fn mp_f64_bits(bits: u64) -> Vec<u8> {
    let mut o = vec![0xcb];
    o.extend_from_slice(&bits.to_be_bytes());
    o
}
fn mp_str(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut o = if b.len() < 32 {
        vec![0xa0 | (b.len() as u8)]
    } else if b.len() <= u8::MAX as usize {
        vec![0xd9, b.len() as u8]
    } else {
        let mut h = vec![0xda];
        h.extend_from_slice(&(b.len() as u16).to_be_bytes());
        h
    };
    o.extend_from_slice(b);
    o
}
fn mp_bin(data: &[u8]) -> Vec<u8> {
    let mut o = if data.len() <= u8::MAX as usize {
        vec![0xc4, data.len() as u8]
    } else {
        let mut h = vec![0xc5];
        h.extend_from_slice(&(data.len() as u16).to_be_bytes());
        h
    };
    o.extend_from_slice(data);
    o
}
fn mp_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut o = if items.len() < 16 {
        vec![0x90 | (items.len() as u8)]
    } else {
        let mut h = vec![0xdc];
        h.extend_from_slice(&(items.len() as u16).to_be_bytes());
        h
    };
    for it in items {
        o.extend_from_slice(it);
    }
    o
}
fn mp_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut o = if entries.len() < 16 {
        vec![0x80 | (entries.len() as u8)]
    } else {
        let mut h = vec![0xde];
        h.extend_from_slice(&(entries.len() as u16).to_be_bytes());
        h
    };
    for (k, v) in entries {
        o.extend_from_slice(k);
        o.extend_from_slice(v);
    }
    o
}
fn hex_addr(a: &[u8; 20]) -> String {
    let mut s = String::with_capacity(42);
    s.push_str("0x");
    for &b in a {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Encode a full 59/59 Exchange + 16/16 Locus `#115` `abci_state.rmp` file
/// grounded in `NAMED_RMP` + the populated real-format `#115` slot fixtures.
fn encode_real_115_state_rmp(
    height: u64,
    round: u64,
    time_text: &str,
    prev_time_text: &str,
    chain_name: &str,
    display_names: &BTreeMap<[u8; 20], String>,
) -> Vec<u8> {
    let base = read_state_file(NAMED_RMP).expect("parse baseline named.rmp");

    let empty_map = mp_map(&[]);
    let empty_arr = mp_array(&[]);
    let empty_hl = mp_map(&[(mp_str("spot_to_range"), mp_map(&[]))]);
    let empty_ms = mp_map(&[(mp_str("user_to_multi_sig_signers"), mp_map(&[]))]);
    let empty_v48 = mp_map(&[(
        mp_str("risk_free_rate"),
        mp_map(&[
            (mp_str("v"), mp_map(&[])),
            (mp_str("m"), mp_nil()),
            (
                mp_str("b"),
                mp_map(&[
                    (mp_str("last_bucket"), mp_u64(0)),
                    (mp_str("bucket_millis"), mp_u64(1000)),
                ]),
            ),
        ]),
    )]);
    let empty_agent = mp_map(&[
        (mp_str("user_to_main_agent"), mp_array(&[])),
        (mp_str("user_to_extra_agents"), mp_array(&[])),
        (mp_str("agent_to_user"), mp_array(&[])),
        (mp_str("address_to_nonce_set"), mp_array(&[])),
        (mp_str("user_to_pending_agent_removals"), mp_array(&[])),
    ]);
    let empty_sub = mp_map(&[
        (mp_str("user_to_sub_accounts"), mp_array(&[])),
        (mp_str("sub_account_to_master"), mp_array(&[])),
    ]);
    let empty_staking = mp_map(&[
        (mp_str("epoch_states"), mp_map(&[])),
        (mp_str("active_epoch"), mp_u64(0)),
        (
            mp_str("cur_epoch_state"),
            mp_map(&[
                (mp_str("validator_states"), mp_map(&[])),
                (mp_str("start_time"), mp_str("1970-01-01T00:00:00")),
            ]),
        ),
        (mp_str("cur_epoch"), mp_u64(0)),
        (mp_str("epoch_duration_seconds"), mp_u64(60)),
        (mp_str("allowed_validators"), mp_array(&[])),
    ]);
    let empty_twap = mp_map(&[
        (mp_str("running_heap"), mp_array(&[])),
        (mp_str("user_to_id_to_state"), mp_map(&[])),
        (mp_str("user_to_id_to_waiting"), mp_map(&[])),
    ]);
    let empty_pt = mp_map(&[
        (mp_str("gpa"), mp_nil()),
        (mp_str("gpc"), mp_map(&[(mp_str("gm"), mp_u64(1))])),
        (mp_str("pgp"), mp_array(&[])),
        (
            mp_str("prp"),
            mp_map(&[
                (mp_str("d"), mp_f64_bits(0)),
                (mp_str("D"), mp_f64_bits(0)),
                (mp_str("r"), mp_f64_bits(0)),
                (mp_str("b"), mp_nil()),
                (mp_str("a"), mp_bool(false)),
                (mp_str("A"), mp_nil()),
            ]),
        ),
        (mp_str("mdb"), mp_u64(0)),
    ]);
    let empty_sig = mp_map(&[
        (
            mp_str("tracker"),
            mp_map(&[
                (mp_str("name"), mp_str("lhvt")),
                (
                    mp_str("hsc"),
                    mp_map(&[(mp_str("q"), mp_f64_bits(0)), (mp_str("i"), mp_f64_bits(0))]),
                ),
                (mp_str("i"), mp_map(&[])),
            ]),
        ),
        (mp_str("qrs"), mp_array(&[])),
        (mp_str("highest_quorum_height"), mp_u64(0)),
        (mp_str("htm"), mp_map(&[])),
        (mp_str("adu"), mp_f64_bits(0)),
        (
            mp_str("h"),
            mp_map(&[(mp_str("q"), mp_bool(false)), (mp_str("l"), mp_nil())]),
        ),
    ]);
    let empty_emsc = mp_map(&[
        (mp_str("uta"), mp_map(&[])),
        (
            mp_str("mou"),
            mp_map(&[
                (
                    mp_str("u"),
                    mp_array(&[mp_array(&[]), mp_array(&[]), mp_array(&[])]),
                ),
                (mp_str("l"), mp_str("Oracle")),
            ]),
        ),
    ]);
    let empty_lmsc = mp_map(&[
        (mp_str("apw"), mp_f64_bits(0)),
        (mp_str("ape"), mp_bool(false)),
        (mp_str("tse"), mp_bool(false)),
        (mp_str("mts"), mp_u64(0)),
        (mp_str("nts"), mp_u64(0)),
        (mp_str("uts"), mp_map(&[])),
        (mp_str("scri"), mp_bool(false)),
    ]);

    let ctx_bytes = mp_map(&[
        (mp_str("hardfork_height"), mp_u64(0)),
        (
            mp_str("hardfork"),
            mp_map(&[(mp_str("version"), mp_u64(115)), (mp_str("round"), mp_u64(0))]),
        ),
        (mp_str("height"), mp_u64(height)),
        (mp_str("tx_index"), mp_nil()),
        (mp_str("round"), mp_u64(round)),
        (mp_str("time"), mp_str(time_text)),
        (mp_str("prev_time"), mp_str(prev_time_text)),
        (mp_str("next_oid"), mp_u64(100)),
        (mp_str("next_lid"), mp_u64(200)),
        (mp_str("next_twap_id"), mp_u64(300)),
        (mp_str("system_nonce"), mp_u64(400)),
        (mp_str("use_system_nonce"), mp_bool(false)),
        (mp_str("mac"), mp_u64(0)),
    ]);

    let chn_bytes = mp_str(chain_name);

    let names_entries: Vec<(Vec<u8>, Vec<u8>)> = display_names
        .iter()
        .map(|(addr, name)| (mp_str(&hex_addr(addr)), mp_str(name)))
        .collect();
    let display_names_bytes = mp_map(&names_entries);

    encode_named_checkpoint(|field, out| {
        match field {
            CheckpointField::Exchange { slot, .. } => {
                let bytes: &[u8] = match slot {
                    1 => PERP_POP,
                    2 => SPOT_POP,
                    3 => &empty_agent,
                    6 => &empty_sub,
                    8 => BRIDGE2_POP,
                    9 => &empty_staking,
                    10 => CSTAKING_POP,
                    18 => &empty_twap,
                    19 => &display_names_bytes,
                    21 => &empty_map,
                    22 => &empty_hl,
                    31 => HYPER_POP,
                    32 => V32_POP,
                    34 => &empty_map,
                    35 => &empty_ms,
                    36 => &empty_map,
                    39 => V39_POP,
                    40 => &empty_map,
                    41 => DELAYER_POP,
                    48 => &empty_v48,
                    49 => &empty_map,
                    52 => &empty_arr,
                    53 => &empty_pt,
                    56 | 57 => &empty_sig,
                    58 => &empty_emsc,
                    _ => base.exchange.fields[slot].expect("baseline exchange field present"),
                };
                out.extend_from_slice(bytes);
            }
            CheckpointField::Locus { index, .. } => {
                let bytes: &[u8] = match index {
                    0 => &ctx_bytes,
                    1 => CLS_POP,
                    2 => SCL_POP,
                    3 => FTR_POP,
                    4 => &empty_arr,
                    5 => &chn_bytes,
                    7 => &empty_map,
                    8 => BLP_POP,
                    10 => &empty_map,
                    11 => &empty_arr,
                    12 => &empty_map,
                    15 => &empty_lmsc,
                    _ => base.locus.fields[index].expect("baseline locus field present"),
                };
                out.extend_from_slice(bytes);
            }
        }
        Ok::<(), ()>(())
    })
    .expect("encode full 59/59 #115 abci_state.rmp")
}

// --- Native RocksDB EvmState key/value encoders matching #115 Ea/Ec/Es ---

fn make_ea_key(addr: &[u8; 20]) -> Vec<u8> {
    [DbKind::EvmStateAccounts.prefix_bytes().as_slice(), addr].concat()
}
fn make_es_key(addr: &[u8; 20], slot_be: &[u8; 32]) -> Vec<u8> {
    [
        DbKind::EvmStateStorage.prefix_bytes().as_slice(),
        addr,
        slot_be,
    ]
    .concat()
}
fn make_ea_val(balance_be: &[u8; 32], nonce: u64, code_hash: &[u8; 32]) -> Vec<u8> {
    mp_map(&[
        (mp_str("b"), mp_bin(balance_be)),
        (mp_str("n"), mp_u64(nonce)),
        (mp_str("c"), mp_bin(code_hash)),
    ])
}

/// Checkpoint live RocksDB EvmState at `height` and restore an independent
/// `OwnedDatabase` via `OwnedHome::from_checkpoint`.
fn snapshot_and_open_evm(
    dbs: &BTreeMap<RocksDbShard, Arc<node115_rocksdb_checkpoint::OwnedDatabase>>,
    ckpt_home: &DbHome,
    restore_dir: &Path,
    height: u64,
) -> (PathBuf, node115_rocksdb_checkpoint::OwnedDatabase) {
    let snap = checkpoint_evm(dbs, ckpt_home, height, |_| {}).unwrap();
    assert!(snap.marker.as_ref().unwrap().is_ok());
    let restore_home = DbHome::new(restore_dir).unwrap();
    fs::create_dir_all(restore_home.root()).unwrap();
    let candidate = ckpt_home.find_checkpoint_at(height).unwrap();
    let (restored_owner, _) = OwnedHome::<true>::from_checkpoint(
        &restore_home,
        &candidate,
        CheckpointMode::Checkpoint,
        |p| fs::remove_dir_all(p),
        run_command,
    )
    .unwrap();
    let evm_db = restored_owner.open(RocksDbShard::EvmState, Some(1));
    (snap.directory, evm_db)
}

// --- Real secp256k1 SignedActionBundle helpers (ZERO HLNACT01 prefix) ---

fn sign_l1_action<'a>(
    signer: &TestValidator,
    chain: ChainSelector,
    action: &'a [u8],
    nonce: u64,
) -> SignedAction<'a> {
    let mut sa = SignedAction {
        signature: [0u8; 65],
        vault_address: None,
        action,
        is_frontend: false,
        nonce,
        expires_after: None,
    };
    let parsed = NamedAction::parse(action).expect("valid NamedAction msgpack");
    let digest = parsed
        .signing_digest(&sa.context(chain), None)
        .expect("signing digest");
    let wire_sig = signer.sign_digest_wire(&digest);
    sa.signature = wire_sig_to_consensus(&wire_sig);
    sa
}

fn encode_clients(clients: &[Client]) -> Vec<u8> {
    let refs: Vec<&Client> = clients.iter().collect();
    encode_client_blocks_reply(&refs).expect("encode #115 ClientBlocks")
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

/// Build a real 2-epoch historical voter set:
/// - Epoch 0 (`round >= 0`): `[V0, V1, V2, V3]` (100 stake each; quorum > 266 -> 3/4)
/// - Epoch 1 (`round >= 3`): `[V1, V2, V3, V4]` (100 stake each; V0 rotated out, V4 in)
fn make_two_epoch_execution(
    epoch0: &[TestValidator],
    epoch1: &[TestValidator],
    epoch1_round: u64,
) -> NvExecution<NvProposers> {
    let make_set = |vals: &[TestValidator]| StakeSet {
        stakes: StakeMap::tree(vals.iter().map(|v| (v.address, v.stake))),
        validators: vals.iter().map(|v| v.address).collect(),
        validator_count: vals.len() as u64,
    };
    let mut jailed = BTreeMap::new();
    jailed.insert(0, BTreeSet::new());
    jailed.insert(epoch1_round, BTreeSet::new());
    NvExecution {
        context: Context {
            pair: [0, 0],
            quorum_fraction_bits: (2.0_f64 / 3.0_f64).to_bits(),
        },
        history: StakeHistory::new(
            Rounds::tree([(0, make_set(epoch0)), (epoch1_round, make_set(epoch1))]),
            0,
            epoch1_round,
            0,
        ),
        proposers: NvProposers {
            jailed,
            base: 0,
            extra_members: BTreeSet::new(),
        },
    }
}

#[test]
fn bootstrap_verify_historical_qc_execute_to_59_slot_root_restart_and_relay() {
    let tmp = TempDir::new("e2e-59slot");
    let data_dir = tmp.path().join("node_data");
    let live_home = DbHome::new(&tmp.path().join("live_db")).unwrap();
    let ckpt_home = DbHome::new(&tmp.path().join("ckpt_db")).unwrap();
    let ckpt_h30_dir = tmp.path().join("ckpt_h30");
    let ckpt_h32_dir = tmp.path().join("ckpt_h32");
    let ckpt_h34_dir = tmp.path().join("ckpt_h34");
    for d in [
        &data_dir,
        live_home.root(),
        ckpt_home.root(),
        &ckpt_h30_dir,
        &ckpt_h32_dir,
        &ckpt_h34_dir,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    let broadcaster = TestValidator::from_seed(0x41, 10);
    let alice = TestValidator::from_seed(0x51, 10);
    let bob = TestValidator::from_seed(0x52, 10);
    let carol = TestValidator::from_seed(0x53, 10);
    let cluster_e0 = TestCluster::with_stakes(
        &[(0x10, 100), (0x11, 100), (0x12, 100), (0x13, 100)],
        [0, 0],
        2.0 / 3.0,
    );
    let cluster_e1 = TestCluster::with_stakes(
        &[(0x11, 100), (0x12, 100), (0x13, 100), (0x14, 100)],
        [0, 0],
        2.0 / 3.0,
    );
    let consensus = make_two_epoch_execution(&cluster_e0.validators, &cluster_e1.validators, 3);

    // 1. Seed native RocksDB 8.1.1 EvmState + real 59/59 abci_state.rmp at H=30.
    let dbs = open_all(&live_home);
    let evm_live = dbs.get(&RocksDbShard::EvmState).expect("EvmState shard");
    let mut bal30 = [0u8; 32];
    bal30[31] = 100;
    let code_hash = [0xaa; 32];
    let slot0 = [0x01; 32];
    evm_live
        .put_raw(&make_ea_key(&alice.address), &make_ea_val(&bal30, 1, &code_hash))
        .unwrap();
    evm_live
        .put_raw(&make_es_key(&alice.address, &slot0), &mp_bin(&[0x10; 32]))
        .unwrap();
    let (snap_dir_h30, evm_h30) =
        snapshot_and_open_evm(&dbs, &ckpt_home, &tmp.path().join("restore_h30"), 30);

    let rmp_h30_path = ckpt_h30_dir.join("abci_state.rmp");
    fs::write(
        &rmp_h30_path,
        encode_real_115_state_rmp(
            30,
            0,
            "2025-01-01T00:00:00",
            "2024-12-31T23:59:59",
            "Testnet",
            &BTreeMap::new(),
        ),
    )
    .unwrap();

    let expected_h30 = inspect_node115_checkpoint(&rmp_h30_path, &snap_dir_h30, &evm_h30)
        .expect("inspect H=30 #115 checkpoint");
    assert_eq!(expected_h30.height, 30);
    assert_eq!(expected_h30.chain, ChainName::Testnet);

    // 2. Bootstrap Node115ReplaySession at H=30 verifying all 59/59 slots & initial root.
    let mut session = Node115ReplaySession::open(
        ChainName::Testnet,
        &data_dir,
        &rmp_h30_path,
        &snap_dir_h30,
        &evm_h30,
        Some(expected_h30.state_root),
    )
    .expect("bootstrap #115 replay session at H=30");
    seed_resting_perp_order(session.engine_mut(), alice.address, 42);
    session.engine_mut().credit_spot_user_balance(bob.address, 0, 0).unwrap();
    session.engine_mut().credit_spot_user_balance(carol.address, 0, 0).unwrap();
    session.persist_durable().unwrap();
    assert_eq!(session.engine().open_orders_for_user(&alice.address).len(), 1);

    // 3. Build Epoch-0 certified #115 ClientBlocks (rounds 1 & 2) with real
    //    secp256k1-signed SignedActionBundle attachments (ZERO HLNACT01 prefix).
    let t1_ms = ((BASE_UNIX_SECS + 1) as u64) * 1_000;
    let t2_ms = ((BASE_UNIX_SECS + 2) as u64) * 1_000;
    let alice_name_body = L1Action::SetDisplayName {
        display_name: "alice-h31",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let alice_cancel_body = OrderAction::Cancel {
        cancels: vec![Cancel { asset: 0, oid: 42 }],
        f: false,
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let bob_name_body = L1Action::SetDisplayName {
        display_name: "bob-h32",
    }
    .encode(ContainerMode::Map)
    .unwrap();

    let sa_alice_name = sign_l1_action(&alice, ChainSelector::Testnet, &alice_name_body, t1_ms);
    let sa_alice_cancel =
        sign_l1_action(&alice, ChainSelector::Testnet, &alice_cancel_body, t1_ms + 1);
    let sa_bob_name = sign_l1_action(&bob, ChainSelector::Testnet, &bob_name_body, t2_ms);

    let bundle_r1 = encode_signed_action_bundle(
        &[sa_alice_name, sa_alice_cancel],
        1001,
        |digest| wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest)),
    )
    .unwrap();
    let bundle_r2 = encode_signed_action_bundle(
        &[sa_bob_name],
        1002,
        |digest| wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest)),
    )
    .unwrap();

    let (batch_e0, qc_r2) = cluster_e0.build_qc_chain(
        cluster_e0.genesis_qc(),
        vec![vec![bundle_r1], vec![bundle_r2]],
        &[0, 1, 2],
    );
    let summary_e0 = session
        .apply_certified_client_blocks(&encode_clients(&batch_e0), TEST_LIMIT, &consensus)
        .expect("epoch-0 certified #115 blocks must verify and execute");
    assert_eq!(summary_e0.blocks_applied, 2);
    assert_eq!(session.engine().display_name(&alice.address), Some("alice-h31"));
    assert_eq!(session.engine().display_name(&bob.address), Some("bob-h32"));
    assert!(
        session.engine().open_orders_for_user(&alice.address).is_empty(),
        "real SignedActionBundle Cancel must cancel seeded order 42"
    );

    // 4. Advance native RocksDB EvmState + abci_state.rmp to H=32 and verify
    //    ALL 59/59 Exchange slots & 16/16 Locus children.
    let mut bal32 = [0u8; 32];
    bal32[31] = 250;
    evm_live
        .put_raw(&make_ea_key(&alice.address), &make_ea_val(&bal32, 2, &code_hash))
        .unwrap();
    evm_live
        .put_raw(&make_es_key(&alice.address, &slot0), &mp_bin(&[0x22; 32]))
        .unwrap();
    let (snap_dir_h32, evm_h32) =
        snapshot_and_open_evm(&dbs, &ckpt_home, &tmp.path().join("restore_h32"), 32);

    let mut names_h32 = BTreeMap::new();
    names_h32.insert(
        alice.address,
        session.engine().display_name(&alice.address).unwrap().to_owned(),
    );
    names_h32.insert(
        bob.address,
        session.engine().display_name(&bob.address).unwrap().to_owned(),
    );
    let rmp_h32_path = ckpt_h32_dir.join("abci_state.rmp");
    fs::write(
        &rmp_h32_path,
        encode_real_115_state_rmp(
            32,
            2,
            "2025-01-01T00:00:02",
            "2025-01-01T00:00:01",
            "Testnet",
            &names_h32,
        ),
    )
    .unwrap();

    let expected_h32 = inspect_node115_checkpoint(&rmp_h32_path, &snap_dir_h32, &evm_h32)
        .expect("inspect expected H=32 59/59 snapshot");
    let verified_h32 = session
        .verify_post_replay_root(&rmp_h32_path, &snap_dir_h32, &evm_h32, &expected_h32)
        .expect("59/59 state root at H=32 must match");
    assert_eq!(
        diff_59_slots(&expected_h30, &verified_h32),
        vec![
            (0, "locus"),
            (19, "user_to_display_name"),
            (31, "hyper_evm"),
        ]
    );
    assert_ne!(expected_h30.state_root, verified_h32.state_root);

    // 5. Persist durable checkpoint at round 2, drop session, restart from disk.
    session.persist_durable().expect("persist durable checkpoint at round 2");
    assert_eq!(session.last_durable_height(), 2);
    assert_eq!(session.last_durable_round(), 2);
    let expected_engine_root = session.engine().abci_state_root();
    drop(session);

    // 6. Restart from disk and serve persisted #115 ClientBlocks over loopback TCP
    //    to a fresh catching-up follower peer (single owner of RocksDB EvmState LOCK).
    {
        let shared_engine = Arc::new(RwLock::new(
            NodeEngine::open_or_restore(ChainName::Testnet, &data_dir).unwrap(),
        ));
        {
            let eng = shared_engine.read().unwrap();
            assert_eq!(eng.latest_height(), 2);
            assert_eq!(eng.latest_round(), 2);
            assert_eq!(eng.abci_state_root(), expected_engine_root);
            assert_eq!(eng.verified_clients().len(), 2);
            assert_eq!(eng.display_name(&alice.address), Some("alice-h31"));
            assert_eq!(eng.display_name(&bob.address), Some("bob-h32"));
        }
        let server = ClientBlocksServer::bind(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            &shared_engine,
        )
        .unwrap();

        let follower_dir = TempDir::new("follower-relay");
        let mut fe = NodeEngine::open_or_restore(ChainName::Testnet, follower_dir.path()).unwrap();
        seed_resting_perp_order(&mut fe, alice.address, 42);
        fe.credit_spot_user_balance(bob.address, 0, 0).unwrap();
        fe.credit_spot_user_balance(carol.address, 0, 0).unwrap();
        fe.persist_checkpoint().unwrap();
        let follower_engine = Arc::new(RwLock::new(fe));
        let shared_consensus = Arc::new(Mutex::new(make_two_epoch_execution(
            &cluster_e0.validators,
            &cluster_e1.validators,
            3,
        )));
        let mut follower = QcFollower::new(
            Arc::clone(&follower_engine),
            Arc::clone(&shared_consensus),
            vec![server.peer()],
        );
        follower.poll().expect("QcFollower catch-up from restarted node");
        assert_eq!(
            follower.reported_states().get(&server.peer()).map(String::as_str),
            Some("in sync"),
            "reported states: {:?}",
            follower.reported_states()
        );
        {
            let eng = follower_engine.read().unwrap();
            assert_eq!(eng.latest_round(), 2);
            assert_eq!(eng.verified_clients().len(), 2);
            assert_eq!(eng.display_name(&alice.address), Some("alice-h31"));
            assert_eq!(eng.display_name(&bob.address), Some("bob-h32"));
        }
        drop(server);
        drop(shared_engine);
    }

    // Re-open full Node115ReplaySession at H=32 (verifying 59/59 root & persisted state).
    let mut restarted = Node115ReplaySession::open(
        ChainName::Testnet,
        &data_dir,
        &rmp_h32_path,
        &snap_dir_h32,
        &evm_h32,
        Some(verified_h32.state_root),
    )
    .expect("restart cleanly from persisted H=32 checkpoint");
    assert_eq!(restarted.last_durable_height(), 2);
    assert_eq!(restarted.last_durable_round(), 2);
    assert_eq!(restarted.engine().abci_state_root(), expected_engine_root);
    assert_eq!(restarted.engine().verified_clients().len(), 2);
    assert_eq!(restarted.engine().display_name(&alice.address), Some("alice-h31"));
    assert_eq!(restarted.engine().display_name(&bob.address), Some("bob-h32"));

    // 7. Continue executing Epoch-1 blocks (rounds 3 & 4) certified by the ROTATED
    //    historical voter set [V1, V2, V3, V4] after restart through next 59/59 root H=34!
    let t3_ms = ((BASE_UNIX_SECS + 3) as u64) * 1_000;
    let carol_name_body = L1Action::SetDisplayName {
        display_name: "carol-h34",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let sa_carol = sign_l1_action(&carol, ChainSelector::Testnet, &carol_name_body, t3_ms);
    let bundle_r3 = encode_signed_action_bundle(
        &[sa_carol],
        1003,
        |digest| wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest)),
    )
    .unwrap();
    let empty_bundle_r4 = encode_signed_action_bundle(
        &[],
        1004,
        |digest| wire_sig_to_consensus(&broadcaster.sign_digest_wire(digest)),
    )
    .unwrap();

    // Under #115 stake-lag semantics, rounds 3..=4 look up historical epoch-0 stakes
    // (round 0); certify with the rotated quorum subset [V1, V2, V3] (excluding V0).
    let (batch_e1, _) = cluster_e0.build_qc_chain(
        qc_r2,
        vec![vec![bundle_r3], vec![empty_bundle_r4]],
        &[1, 2, 3],
    );
    let summary_e1 = restarted
        .apply_certified_client_blocks(&encode_clients(&batch_e1), TEST_LIMIT, &consensus)
        .expect("rotated epoch-1 historical voter set must verify and execute post-restart");
    assert_eq!(summary_e1.blocks_applied, 2);
    assert_eq!(restarted.engine().latest_round(), 4);
    assert_eq!(restarted.engine().display_name(&carol.address), Some("carol-h34"));

    // Update native RocksDB EvmState + abci_state.rmp to H=34 and verify all 59/59 slots.
    evm_live
        .put_raw(&make_ea_key(&carol.address), &make_ea_val(&bal32, 1, &code_hash))
        .unwrap();
    let (snap_dir_h34, evm_h34) =
        snapshot_and_open_evm(&dbs, &ckpt_home, &tmp.path().join("restore_h34"), 34);

    let mut names_h34 = names_h32.clone();
    names_h34.insert(
        carol.address,
        restarted.engine().display_name(&carol.address).unwrap().to_owned(),
    );
    let rmp_h34_path = ckpt_h34_dir.join("abci_state.rmp");
    fs::write(
        &rmp_h34_path,
        encode_real_115_state_rmp(
            34,
            4,
            "2025-01-01T00:00:04",
            "2025-01-01T00:00:03",
            "Testnet",
            &names_h34,
        ),
    )
    .unwrap();
    let expected_h34 = inspect_node115_checkpoint(&rmp_h34_path, &snap_dir_h34, &evm_h34)
        .expect("inspect H=34 snapshot");
    let verified_h34 = restarted
        .verify_post_replay_root(&rmp_h34_path, &snap_dir_h34, &evm_h34, &expected_h34)
        .expect("post-restart 59/59 state root at H=34 must match");
    assert_eq!(
        diff_59_slots(&verified_h32, &verified_h34),
        vec![
            (0, "locus"),
            (19, "user_to_display_name"),
            (31, "hyper_evm"),
        ]
    );
    restarted.persist_durable().unwrap();
    assert_eq!(restarted.last_durable_height(), 4);
    assert_eq!(restarted.last_durable_round(), 4);
}

#[test]
fn negative_controls_wrong_sig_missing_voter_changed_tx_skipped_height_and_truncated_state() {
    let tmp = TempDir::new("neg-controls-59slot");
    let data_dir = tmp.path().join("node_data");
    let live_home = DbHome::new(&tmp.path().join("live_db")).unwrap();
    let ckpt_home = DbHome::new(&tmp.path().join("ckpt_db")).unwrap();
    let ckpt_dir = tmp.path().join("ckpt");
    for d in [&data_dir, live_home.root(), ckpt_home.root(), &ckpt_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let broadcaster = TestValidator::from_seed(0x41, 10);
    let alice = TestValidator::from_seed(0x51, 10);
    let bob = TestValidator::from_seed(0x52, 10);
    let rogue_voter = TestValidator::from_seed(0x99, 100);
    let cluster = TestCluster::with_stakes(
        &[(0x10, 100), (0x11, 100), (0x12, 100), (0x13, 100)],
        [0, 0],
        2.0 / 3.0,
    );
    let consensus = cluster.execution();

    // Seed native RocksDB EvmState + valid 59/59 abci_state.rmp at H=30.
    let dbs = open_all(&live_home);
    let evm_live = dbs.get(&RocksDbShard::EvmState).expect("EvmState shard");
    let mut bal = [0u8; 32];
    bal[31] = 55;
    evm_live
        .put_raw(&make_ea_key(&alice.address), &make_ea_val(&bal, 1, &[0xbb; 32]))
        .unwrap();
    let (snap_dir, evm_db) =
        snapshot_and_open_evm(&dbs, &ckpt_home, &tmp.path().join("restore_h30"), 30);

    let valid_rmp = encode_real_115_state_rmp(
        30,
        0,
        "2025-01-01T00:00:00",
        "2024-12-31T23:59:59",
        "Testnet",
        &BTreeMap::new(),
    );
    let rmp_path = ckpt_dir.join("abci_state.rmp");
    fs::write(&rmp_path, &valid_rmp).unwrap();

    // Bootstrap cleanly and commit 1 valid block so durable height == 1, round == 1.
    let mut session = Node115ReplaySession::open(
        ChainName::Testnet,
        &data_dir,
        &rmp_path,
        &snap_dir,
        &evm_db,
        None,
    )
    .expect("bootstrap baseline");
    let t1_ms = ((BASE_UNIX_SECS + 1) as u64) * 1_000;
    let body1 = L1Action::SetDisplayName {
        display_name: "alice-durable",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let sa1 = sign_l1_action(&alice, ChainSelector::Testnet, &body1, t1_ms);
    let bundle1 = encode_signed_action_bundle(
        &[sa1],
        2001,
        |d| wire_sig_to_consensus(&broadcaster.sign_digest_wire(d)),
    )
    .unwrap();
    let (batch1, qc1) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![bundle1]], &[0, 1, 2]);
    session
        .apply_certified_client_blocks(&encode_clients(&batch1), TEST_LIMIT, &consensus)
        .unwrap();
    session.persist_durable().unwrap();

    let durable_height = session.last_durable_height();
    let durable_round = session.last_durable_round();
    let durable_root = session.engine().abci_state_root();
    assert_eq!(durable_height, 1);
    assert_eq!(durable_round, 1);

    let assert_durable_intact = |s: &Node115ReplaySession, control: &str| {
        assert_eq!(s.last_durable_height(), durable_height, "{control}: durable height changed");
        assert_eq!(s.last_durable_round(), durable_round, "{control}: durable round changed");
        assert_eq!(s.engine().latest_height(), durable_height, "{control}: live height mutated");
        assert_eq!(s.engine().latest_round(), durable_round, "{control}: live round mutated");
        assert_eq!(s.engine().abci_state_root(), durable_root, "{control}: state root mutated");
        assert_eq!(s.engine().verified_clients().len(), 1, "{control}: verified_clients mutated");
        assert_eq!(s.engine().display_name(&bob.address), None, "{control}: bob leaked into state");
    };

    let t2_ms = ((BASE_UNIX_SECS + 2) as u64) * 1_000;
    let body2 = L1Action::SetDisplayName {
        display_name: "bob-candidate",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let sa2 = sign_l1_action(&bob, ChainSelector::Testnet, &body2, t2_ms);
    let bundle2 = encode_signed_action_bundle(
        &[sa2],
        2002,
        |d| wire_sig_to_consensus(&broadcaster.sign_digest_wire(d)),
    )
    .unwrap();
    let (valid_batch2, _) =
        cluster.build_qc_chain(qc1.clone(), vec![vec![bundle2.clone()]], &[0, 1, 2]);

    // === CONTROL 1a: Wrong QC voter signature (bad recovery byte v=29) ===
    let mut bad_qc_sig = valid_batch2.clone();
    bad_qc_sig[0]
        .block
        .commit_proof
        .as_mut()
        .unwrap()
        .quorum_certificate
        .votes[0]
        .signature
        .recovery = 29;
    let err_1a = session
        .apply_certified_client_blocks(&encode_clients(&bad_qc_sig), TEST_LIMIT, &consensus)
        .expect_err("wrong QC signature must be rejected pre-execution");
    assert!(
        matches!(err_1a, Node115ReplayError::ClientBlockSync(ClientBlockSyncError::BatchVerification(_))),
        "expected BatchVerification rejection, got {err_1a:?}"
    );
    assert_durable_intact(&session, "control-1a-wrong-qc-sig");

    // === CONTROL 1b: Wrong SignedActionBundle broadcaster signature (v=29) ===
    let mut bad_broadcaster_bundle = bundle2.clone();
    let last = bad_broadcaster_bundle.len() - 1;
    bad_broadcaster_bundle[last] = 29;
    let curve = verification_primitives().curve;
    assert_eq!(
        hl_node::client_block_sync::decode_signed_action_bundle(&bad_broadcaster_bundle, &curve),
        None,
        "bad broadcaster sig v=29 must fail SignedActionBundle decode"
    );

    // === CONTROL 2a: Missing / unlisted voter (rogue validator not in historical set) ===
    let mut unlisted_batch = valid_batch2.clone();
    let fake_sig = rogue_voter.sign_digest_wire(&[0x55; 32]);
    unlisted_batch[0]
        .block
        .commit_proof
        .as_mut()
        .unwrap()
        .quorum_certificate
        .votes[2] = QuorumVote {
        signer: rogue_voter.address,
        signature: fake_sig,
    };
    let err_2a = session
        .apply_certified_client_blocks(&encode_clients(&unlisted_batch), TEST_LIMIT, &consensus)
        .expect_err("unlisted voter dropping below quorum must be rejected");
    assert!(
        matches!(err_2a, Node115ReplayError::ClientBlockSync(ClientBlockSyncError::BatchVerification(_))),
        "expected BatchVerification rejection, got {err_2a:?}"
    );
    assert_durable_intact(&session, "control-2a-unlisted-voter");

    // === CONTROL 2b: Insufficient quorum (only 2 of 4 historical voters = 50% < 66.7%) ===
    let (low_quorum_batch, _) =
        cluster.build_qc_chain(qc1.clone(), vec![vec![bundle2.clone()]], &[0, 1]);
    let err_2b = session
        .apply_certified_client_blocks(&encode_clients(&low_quorum_batch), TEST_LIMIT, &consensus)
        .expect_err("below-quorum historical voter set must be rejected");
    assert!(
        matches!(err_2b, Node115ReplayError::ClientBlockSync(ClientBlockSyncError::BatchVerification(_))),
        "expected BatchVerification rejection, got {err_2b:?}"
    );
    assert_durable_intact(&session, "control-2b-below-quorum");

    // === CONTROL 3a: Changed transaction (flipped attachment byte -> BatchVerification) ===
    let mut tampered_tx = valid_batch2.clone();
    tampered_tx[0].attachments[0].bytes[0] ^= 0x01;
    let err_3a = session
        .apply_certified_client_blocks(&encode_clients(&tampered_tx), TEST_LIMIT, &consensus)
        .expect_err("changed attachment byte must be rejected pre-execution");
    assert!(
        matches!(err_3a, Node115ReplayError::ClientBlockSync(ClientBlockSyncError::BatchVerification(_))),
        "expected BatchVerification attachment digest rejection, got {err_3a:?}"
    );
    assert_durable_intact(&session, "control-3a-changed-tx-attachment");

    // === CONTROL 3b: Changed transaction payload -> 59-slot root mismatch pinpointing slot 19 ===
    let mut expected_names = BTreeMap::new();
    expected_names.insert(alice.address, "alice-durable".to_owned());
    let mut altered_names = BTreeMap::new();
    altered_names.insert(alice.address, "alice-TAMPERED".to_owned());
    let expected_rmp_p = ckpt_dir.join("expected_h31.rmp");
    let altered_rmp_p = ckpt_dir.join("altered_h31.rmp");
    fs::write(
        &expected_rmp_p,
        encode_real_115_state_rmp(31, 1, "2025-01-01T00:00:01", "2025-01-01T00:00:00", "Testnet", &expected_names),
    )
    .unwrap();
    fs::write(
        &altered_rmp_p,
        encode_real_115_state_rmp(31, 1, "2025-01-01T00:00:01", "2025-01-01T00:00:00", "Testnet", &altered_names),
    )
    .unwrap();
    let expected_snap = inspect_node115_checkpoint(&expected_rmp_p, &snap_dir, &evm_db).unwrap();
    let err_3b = session
        .verify_post_replay_root(&altered_rmp_p, &snap_dir, &evm_db, &expected_snap)
        .expect_err("altered tx state must fail 59-slot root verification");
    match err_3b {
        Node115ReplayError::RootMismatch { differing_slots, .. } => {
            assert_eq!(differing_slots, vec![(19, "user_to_display_name")]);
        }
        other => panic!("expected RootMismatch on slot 19, got {other:?}"),
    }
    assert_durable_intact(&session, "control-3b-changed-tx-root-mismatch");

    // === CONTROL 4: Skipped height / non-contiguous round (sending round 3 while at round 1) ===
    let (two_blocks, _) = cluster.build_qc_chain(
        qc1.clone(),
        vec![vec![bundle2.clone()], vec![bundle2.clone()]],
        &[0, 1, 2],
    );
    let skipped_round_batch = vec![two_blocks[1].clone()];
    let err_4 = session
        .apply_certified_client_blocks(&encode_clients(&skipped_round_batch), TEST_LIMIT, &consensus)
        .expect_err("skipped height / non-contiguous round must be rejected");
    assert!(
        matches!(
            err_4,
            Node115ReplayError::ClientBlockSync(
                ClientBlockSyncError::ParentDigestMismatch { .. }
                    | ClientBlockSyncError::BatchVerification(_)
            )
        ),
        "expected ParentDigestMismatch/BatchVerification on skipped height, got {err_4:?}"
    );
    assert_durable_intact(&session, "control-4-skipped-height");

    // === CONTROL 5a: Truncated abci_state.rmp (cut by 1 byte & cut mid-file) ===
    let trunc_1 = ckpt_dir.join("truncated_1.rmp");
    fs::write(&trunc_1, &valid_rmp[..valid_rmp.len() - 1]).unwrap();
    assert!(matches!(
        Node115ReplaySession::open(
            ChainName::Testnet,
            &data_dir,
            &trunc_1,
            &snap_dir,
            &evm_db,
            None,
        ),
        Err(Node115ReplayError::StateFileDecode(_))
    ));

    let trunc_half = ckpt_dir.join("truncated_half.rmp");
    fs::write(&trunc_half, &valid_rmp[..valid_rmp.len() / 2]).unwrap();
    assert!(matches!(
        Node115ReplaySession::open(
            ChainName::Testnet,
            &data_dir,
            &trunc_half,
            &snap_dir,
            &evm_db,
            None,
        ),
        Err(Node115ReplayError::StateFileDecode(_))
    ));

    // === CONTROL 5b: Trailing garbage byte appended to abci_state.rmp ===
    let trailing = ckpt_dir.join("trailing.rmp");
    let mut with_extra = valid_rmp.clone();
    with_extra.push(0x00);
    fs::write(&trailing, &with_extra).unwrap();
    assert!(matches!(
        Node115ReplaySession::open(
            ChainName::Testnet,
            &data_dir,
            &trailing,
            &snap_dir,
            &evm_db,
            None,
        ),
        Err(Node115ReplayError::RootProjection(_))
    ));

    // === CONTROL 5c: Truncated verified_clients.bin on persisted restart ===
    drop(session);
    let vc_path = data_dir.join("checkpoint").join("1").join("verified_clients.bin");
    let orig_vc = fs::read(&vc_path).expect("verified_clients.bin present at height 1");
    fs::write(&vc_path, &orig_vc[..orig_vc.len() - 1]).unwrap();
    assert!(matches!(
        Node115ReplaySession::open(
            ChainName::Testnet,
            &data_dir,
            &rmp_path,
            &snap_dir,
            &evm_db,
            None,
        ),
        Err(Node115ReplayError::Engine(_))
    ));

    // === CONTROL 5d: Corrupt lt_hashes.json sidecar safely rebuilt from native RocksDB ===
    fs::write(&vc_path, &orig_vc).unwrap();
    let lt_json_path = snap_dir.join("lt_hashes.json");
    fs::write(&lt_json_path, b"{corrupt json").unwrap();
    let rebuilt_session = Node115ReplaySession::open(
        ChainName::Testnet,
        &data_dir,
        &rmp_path,
        &snap_dir,
        &evm_db,
        None,
    )
    .expect("corrupt lt_hashes.json must be rejected and safely rebuilt from native RocksDB EvmState");
    assert_eq!(rebuilt_session.last_durable_height(), durable_height);
    assert_eq!(rebuilt_session.last_durable_round(), durable_round);
    assert_eq!(rebuilt_session.engine().abci_state_root(), durable_root);

    // === CONTROL 5e: Valid but stale lt_hashes.json sidecar fails closed ===
    // The rebuilt sidecar now matches `evm_db`; bump one `n_elements` digit
    // so it stays schema-valid but no longer describes the paired EvmState.
    // It must be rejected rather than projected into slot 31 while the
    // snapshot reports the rebuilt hashes.
    let sidecar = fs::read_to_string(&lt_json_path).unwrap();
    let marker = "\"n_elements\": ";
    let start = sidecar.find(marker).unwrap() + marker.len();
    let digit = sidecar.as_bytes()[start];
    assert!(digit.is_ascii_digit());
    let mut stale = sidecar.into_bytes();
    stale[start] = if digit == b'9' { b'8' } else { digit + 1 };
    fs::write(&lt_json_path, &stale).unwrap();
    assert!(matches!(
        Node115ReplaySession::open(
            ChainName::Testnet,
            &data_dir,
            &rmp_path,
            &snap_dir,
            &evm_db,
            None,
        ),
        Err(Node115ReplayError::RootProjection(_))
    ));
}
