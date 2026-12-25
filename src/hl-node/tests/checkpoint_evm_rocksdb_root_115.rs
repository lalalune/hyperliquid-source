//! End-to-end offline integration bridging #3910 (native RocksDB 8.1.1 `EvmState`
//! `Ea`/`Ec`/`Es` tables, `checkpoint_evm`, `OwnedHome::from_checkpoint`, `lt_hashes.json`)
//! and #11359 (`hl-node` 59/59 Exchange + 16/16 Locus `Node115RootReport::compute_state_root()`).

#![forbid(unsafe_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

use hl_node::checkpoint_root::{
    MissingRootSlot, Node115RootError, Node115RootReport,
    evm_db_lt_hashes::{
        KECCAK_EMPTY, decode_lt_hashes_sidecar, encode_account_row, encode_contract_row,
        encode_lt_hashes_sidecar, encode_storage_row, read_lt_hashes_sidecar,
        rebuild_evm_lt_hashes, rebuild_evm_lt_hashes_from_kv,
    },
};
use node115_abci::{
    lt_hash::LtHashes,
    state::state_file::read_state_file,
};
use node115_db::{
    db_home::{CheckpointMode, DbHome},
    db_hub::DbKind,
    rocks_db::RocksDbShard,
};
use node115_rocksdb_checkpoint::{
    NativeShardKvStore, OwnedHome, checkpoint_evm, open_all,
};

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
            "hl115-evm-root-{tag}-{}-{}",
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

fn mp_nil() -> Vec<u8> {
    vec![0xc0]
}

fn mp_bool(v: bool) -> Vec<u8> {
    vec![if v { 0xc3 } else { 0xc2 }]
}

fn mp_u64(v: u64) -> Vec<u8> {
    let mut out = vec![0xcf];
    out.extend_from_slice(&v.to_be_bytes());
    out
}

fn mp_f64_bits(bits: u64) -> Vec<u8> {
    let mut out = vec![0xcb];
    out.extend_from_slice(&bits.to_be_bytes());
    out
}

fn mp_str(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() + 3);
    if b.len() < 32 {
        out.push(0xa0 | (b.len() as u8));
    } else {
        out.push(0xd9);
        out.push(u8::try_from(b.len()).unwrap());
    }
    out.extend_from_slice(b);
    out
}

fn mp_bin(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 3);
    if data.len() <= u8::MAX as usize {
        out.push(0xc4);
        out.push(data.len() as u8);
    } else {
        out.push(0xc5);
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(data);
    out
}

fn mp_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x90 | u8::try_from(items.len()).unwrap());
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn mp_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x80 | u8::try_from(entries.len()).unwrap());
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

struct FullStateBuffers {
    empty_map: Vec<u8>,
    empty_arr: Vec<u8>,
    empty_hl: Vec<u8>,
    empty_ms: Vec<u8>,
    empty_v48: Vec<u8>,
    empty_agent: Vec<u8>,
    empty_sub: Vec<u8>,
    empty_staking: Vec<u8>,
    empty_twap: Vec<u8>,
    empty_pt: Vec<u8>,
    empty_sig: Vec<u8>,
    empty_emsc: Vec<u8>,
    empty_lmsc: Vec<u8>,
}

impl FullStateBuffers {
    fn new() -> Self {
        Self {
            empty_map: mp_map(&[]),
            empty_arr: mp_array(&[]),
            empty_hl: mp_map(&[(mp_str("spot_to_range"), mp_map(&[]))]),
            empty_ms: mp_map(&[(mp_str("user_to_multi_sig_signers"), mp_map(&[]))]),
            empty_v48: mp_map(&[(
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
            )]),
            empty_agent: mp_map(&[
                (mp_str("user_to_main_agent"), mp_array(&[])),
                (mp_str("user_to_extra_agents"), mp_array(&[])),
                (mp_str("agent_to_user"), mp_array(&[])),
                (mp_str("address_to_nonce_set"), mp_array(&[])),
                (mp_str("user_to_pending_agent_removals"), mp_array(&[])),
            ]),
            empty_sub: mp_map(&[
                (mp_str("user_to_sub_accounts"), mp_array(&[])),
                (mp_str("sub_account_to_master"), mp_array(&[])),
            ]),
            empty_staking: mp_map(&[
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
            ]),
            empty_twap: mp_map(&[
                (mp_str("running_heap"), mp_array(&[])),
                (mp_str("user_to_id_to_state"), mp_map(&[])),
                (mp_str("user_to_id_to_waiting"), mp_map(&[])),
            ]),
            empty_pt: mp_map(&[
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
            ]),
            empty_sig: mp_map(&[
                (
                    mp_str("tracker"),
                    mp_map(&[
                        (mp_str("name"), mp_str("lhvt")),
                        (
                            mp_str("hsc"),
                            mp_map(&[
                                (mp_str("q"), mp_f64_bits(0)),
                                (mp_str("i"), mp_f64_bits(0)),
                            ]),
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
            ]),
            empty_emsc: mp_map(&[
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
            ]),
            empty_lmsc: mp_map(&[
                (mp_str("apw"), mp_f64_bits(0)),
                (mp_str("ape"), mp_bool(false)),
                (mp_str("tse"), mp_bool(false)),
                (mp_str("mts"), mp_u64(0)),
                (mp_str("nts"), mp_u64(0)),
                (mp_str("uts"), mp_map(&[])),
                (mp_str("scri"), mp_bool(false)),
            ]),
        }
    }

    fn build_state<'a>(&'a self) -> node115_abci::state::state_file::StateFile<'a> {
        let mut full = read_state_file(NAMED_RMP).unwrap();
        full.exchange.fields[1] = Some(PERP_POP);
        full.exchange.fields[2] = Some(SPOT_POP);
        full.exchange.fields[3] = Some(&self.empty_agent);
        full.exchange.fields[6] = Some(&self.empty_sub);
        full.exchange.fields[8] = Some(BRIDGE2_POP);
        full.exchange.fields[9] = Some(&self.empty_staking);
        full.exchange.fields[10] = Some(CSTAKING_POP);
        full.exchange.fields[18] = Some(&self.empty_twap);
        full.exchange.fields[19] = Some(&self.empty_map);
        full.exchange.fields[21] = Some(&self.empty_map);
        full.exchange.fields[22] = Some(&self.empty_hl);
        full.exchange.fields[31] = Some(HYPER_POP);
        full.exchange.fields[32] = Some(V32_POP);
        full.exchange.fields[34] = Some(&self.empty_map);
        full.exchange.fields[35] = Some(&self.empty_ms);
        full.exchange.fields[36] = Some(&self.empty_map);
        full.exchange.fields[39] = Some(V39_POP);
        full.exchange.fields[40] = Some(&self.empty_map);
        full.exchange.fields[41] = Some(DELAYER_POP);
        full.exchange.fields[48] = Some(&self.empty_v48);
        full.exchange.fields[49] = Some(&self.empty_map);
        full.exchange.fields[52] = Some(&self.empty_arr);
        full.exchange.fields[53] = Some(&self.empty_pt);
        full.exchange.fields[56] = Some(&self.empty_sig);
        full.exchange.fields[57] = Some(&self.empty_sig);
        full.exchange.fields[58] = Some(&self.empty_emsc);
        full.locus.fields[1] = Some(CLS_POP);
        full.locus.fields[2] = Some(SCL_POP);
        full.locus.fields[3] = Some(FTR_POP);
        full.locus.fields[4] = Some(&self.empty_arr);
        full.locus.fields[7] = Some(&self.empty_map);
        full.locus.fields[8] = Some(BLP_POP);
        full.locus.fields[10] = Some(&self.empty_map);
        full.locus.fields[11] = Some(&self.empty_arr);
        full.locus.fields[12] = Some(&self.empty_map);
        full.locus.fields[15] = Some(&self.empty_lmsc);
        full
    }
}

fn make_ea_key(addr: &[u8; 20]) -> Vec<u8> {
    [DbKind::EvmStateAccounts.prefix_bytes().as_slice(), addr].concat()
}

fn make_ec_key(code_hash: &[u8; 32]) -> Vec<u8> {
    [DbKind::EvmStateContracts.prefix_bytes().as_slice(), code_hash].concat()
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

#[test]
fn evm_rocksdb_checkpoint_restore_rebuilds_lt_hashes_and_computes_59_of_59_state_root() {
    let tmp = TempDir::new("e2e");
    let live_home = DbHome::new(&tmp.path().join("live")).unwrap();
    let ckpt_home = DbHome::new(&tmp.path().join("archive")).unwrap();
    let restore_home = DbHome::new(&tmp.path().join("restored")).unwrap();
    fs::create_dir_all(live_home.root()).unwrap();
    fs::create_dir_all(ckpt_home.root()).unwrap();
    fs::create_dir_all(restore_home.root()).unwrap();

    let dbs = open_all(&live_home);
    let evm_db = dbs.get(&RocksDbShard::EvmState).expect("EvmState shard");

    // 1. Write real #115-encoded Ea, Ec, Es rows into native RocksDB 8.1.1 EvmState.
    let addr_a = [0x11u8; 20];
    let addr_b = [0x22u8; 20];
    let mut bal_a = [0u8; 32];
    bal_a[31] = 0x2a;
    bal_a[24] = 0x05;
    let code_hash = [0x9au8; 32];
    let bytecode = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let mut slot_be = [0u8; 32];
    slot_be[31] = 0x07;
    let mut storage_val_be = [0u8; 32];
    storage_val_be[0] = 0xde;
    storage_val_be[31] = 0xad;

    let ea_val_a = make_ea_val(&bal_a, 17, &code_hash);
    let ea_val_b = mp_map(&[]); // all defaults: balance=0, nonce=0, code_hash=KECCAK_EMPTY
    let ec_val = mp_bin(&bytecode);
    let es_val = mp_bin(&storage_val_be);

    evm_db.put_raw(&make_ea_key(&addr_a), &ea_val_a).unwrap();
    evm_db.put_raw(&make_ea_key(&addr_b), &ea_val_b).unwrap();
    evm_db.put_raw(&make_ec_key(&code_hash), &ec_val).unwrap();
    evm_db.put_raw(&make_es_key(&addr_a, &slot_be), &es_val).unwrap();

    // Verify independent reference LtHashes parity via LtHash::mix_in.
    let mut expected_lt = LtHashes::default();
    let elem_ea_a = encode_account_row(&addr_a, &ea_val_a).unwrap();
    let elem_ea_b = encode_account_row(&addr_b, &ea_val_b).unwrap();
    assert_eq!(elem_ea_a.len(), 92);
    assert_eq!(&elem_ea_b[60..92], &KECCAK_EMPTY);
    expected_lt.accounts_hash.mix_in(&elem_ea_a);
    expected_lt.accounts_hash.mix_in(&elem_ea_b);
    let elem_ec = encode_contract_row(&code_hash, &ec_val).unwrap();
    assert_eq!(elem_ec.len(), 32 + bytecode.len());
    expected_lt.contracts_hash.mix_in(&elem_ec);
    let elem_es = encode_storage_row(&[addr_a.as_slice(), slot_be.as_slice()].concat(), &es_val).unwrap();
    assert_eq!(elem_es.len(), 84);
    expected_lt.storage_hash.mix_in(&elem_es);

    let live_lt = rebuild_evm_lt_hashes(evm_db).unwrap();
    assert_eq!(live_lt, expected_lt);
    assert_eq!(live_lt.accounts_hash.n_elements, 2);
    assert_eq!(live_lt.accounts_hash.n_bytes, 184);
    assert_eq!(live_lt.contracts_hash.n_elements, 1);
    assert_eq!(live_lt.storage_hash.n_elements, 1);
    assert_eq!(live_lt.storage_hash.n_bytes, 84);

    // 2. Checkpoint live RocksDB EvmState -> restore via OwnedHome::from_checkpoint.
    let height = 987_654u64;
    let snap = checkpoint_evm(&dbs, &ckpt_home, height, |_| {}).unwrap();
    assert!(snap.marker.as_ref().unwrap().is_ok());
    assert!(
        RocksDbShard::EvmState
            .checkpoint_complete_marker_path(&snap.directory)
            .is_file()
    );
    drop(dbs);

    let candidate = ckpt_home.find_checkpoint_at(height).unwrap();
    let (restored_owner, _writes) = OwnedHome::<true>::from_checkpoint(
        &restore_home,
        &candidate,
        CheckpointMode::Checkpoint,
        |p| fs::remove_dir_all(p),
        run_command,
    )
    .unwrap();
    let restored_evm = restored_owner.open(RocksDbShard::EvmState, Some(1));

    // Verify restored RocksDB matches live LtHashes bit-for-bit.
    let restored_lt = rebuild_evm_lt_hashes(&restored_evm).unwrap();
    assert_eq!(restored_lt, expected_lt);

    // 3. Feed restored RocksDB + 59/59 StateFile into Node115RootReport::compute_state_root().
    let bufs = FullStateBuffers::new();
    let full = bufs.build_state();

    // Without EvmState LtHashes, slot 31 stays fail-closed missing.
    let missing_report = Node115RootReport::from_state_file_extended(&full).unwrap();
    assert_eq!(
        missing_report.compute_state_root(),
        Err(Node115RootError::MissingSlots(vec![MissingRootSlot {
            index: 31,
            field: "hyper_evm",
        }]))
    );

    // Direct RocksDB -> 59/59 root.
    let report_db = Node115RootReport::from_state_file_and_evm_db(&full, &restored_evm).unwrap();
    assert_eq!(report_db.missing_locus_children().count(), 0);
    assert_eq!(report_db.missing_slots().count(), 0);
    let root_from_db = report_db.compute_state_root().unwrap();
    assert_ne!(root_from_db, [0u8; 32]);

    // Checkpoint sidecar path: rebuilds on miss, saves lt_hashes.json, reloads on hit.
    let (report_ckpt_miss, save_res) =
        Node115RootReport::from_state_file_and_evm_checkpoint(&full, &snap.directory, &restored_evm)
            .unwrap();
    assert!(save_res.is_ok());
    assert_eq!(report_ckpt_miss.compute_state_root().unwrap(), root_from_db);
    assert!(snap.directory.join("lt_hashes.json").is_file());

    // Sidecar decode matches exact LtHashes.
    let sidecar_lt = read_lt_hashes_sidecar(&snap.directory).unwrap();
    assert_eq!(sidecar_lt, expected_lt);
    let reencoded = encode_lt_hashes_sidecar(&sidecar_lt).unwrap();
    assert_eq!(decode_lt_hashes_sidecar(&reencoded).unwrap(), expected_lt);

    // Second call uses cached sidecar and produces identical 59/59 state root.
    let (report_ckpt_hit, save_res2) =
        Node115RootReport::from_state_file_and_evm_checkpoint(&full, &snap.directory, &restored_evm)
            .unwrap();
    assert!(save_res2.is_ok());
    assert_eq!(report_ckpt_hit.compute_state_root().unwrap(), root_from_db);

    // NativeShardKvStore prefix scan parity on the checkpoint shard directory.
    drop(restored_evm);
    let kv = NativeShardKvStore::open(&snap.directory, RocksDbShard::EvmState).unwrap();
    assert_eq!(rebuild_evm_lt_hashes_from_kv(&kv).unwrap(), expected_lt);
}

#[test]
fn evm_rocksdb_mutations_and_malformed_rows_follow_node115_semantics() {
    let tmp = TempDir::new("mut");
    let home = DbHome::new(&tmp.path().join("live")).unwrap();
    fs::create_dir_all(home.root()).unwrap();

    let owner = OwnedHome::<true>::new(home.root().to_string_lossy().into_owned());
    let evm_db = owner.open(RocksDbShard::EvmState, Some(1));

    let addr = [0x44u8; 20];
    let slot_be = [0x55u8; 32];
    let code_hash = [0x66u8; 32];
    let mut val_a = [0u8; 32];
    val_a[31] = 1;
    let mut val_b = [0u8; 32];
    val_b[31] = 2;

    evm_db.put_raw(&make_ea_key(&addr), &mp_map(&[])).unwrap();
    evm_db
        .put_raw(&make_ec_key(&code_hash), &mp_bin(&[0x5b, 0x60, 0x01]))
        .unwrap();
    evm_db
        .put_raw(&make_es_key(&addr, &slot_be), &mp_bin(&val_a))
        .unwrap();

    let bufs = FullStateBuffers::new();
    let full = bufs.build_state();
    let base_root = Node115RootReport::from_state_file_and_evm_db(&full, &evm_db)
        .unwrap()
        .compute_state_root()
        .unwrap();

    // Malformed rows within Ea/Ec/Es prefixes must be skipped per #115 without changing the root.
    evm_db.put_raw(b"Ea\x01\x02", &mp_map(&[])).unwrap(); // truncated 2-byte address suffix
    evm_db.put_raw(&make_ea_key(&[0x77u8; 20]), b"\xc1").unwrap(); // invalid MsgPack
    // Invalid EIP-7702 delegation (0xef 0x01 with 22 bytes instead of 23, and non-zero version byte)
    let mut bad_deleg_len = vec![0u8; 22];
    bad_deleg_len[0] = 0xef;
    bad_deleg_len[1] = 0x01;
    evm_db
        .put_raw(&make_ec_key(&[0x78u8; 32]), &mp_bin(&bad_deleg_len))
        .unwrap();
    let mut bad_deleg_ver = vec![0u8; 23];
    bad_deleg_ver[0] = 0xef;
    bad_deleg_ver[1] = 0x01;
    bad_deleg_ver[2] = 0x01;
    evm_db
        .put_raw(&make_ec_key(&[0x79u8; 32]), &mp_bin(&bad_deleg_ver))
        .unwrap();
    evm_db
        .put_raw(&make_es_key(&addr, &[0x99u8; 32]), &[0xc4, 0x02, 0x00]) // truncated bin
        .unwrap();

    let after_malformed_root = Node115RootReport::from_state_file_and_evm_db(&full, &evm_db)
        .unwrap()
        .compute_state_root()
        .unwrap();
    assert_eq!(after_malformed_root, base_root);

    // Valid EIP-7702 delegation (0xef 0x01 0x00 + 20 bytes = 23 bytes) IS accepted and changes root.
    let mut good_deleg = vec![0u8; 23];
    good_deleg[0] = 0xef;
    good_deleg[1] = 0x01;
    good_deleg[2] = 0x00;
    good_deleg[22] = 0xab;
    evm_db
        .put_raw(&make_ec_key(&[0x7au8; 32]), &mp_bin(&good_deleg))
        .unwrap();
    let after_deleg_root = Node115RootReport::from_state_file_and_evm_db(&full, &evm_db)
        .unwrap()
        .compute_state_root()
        .unwrap();
    assert_ne!(after_deleg_root, base_root);

    // Mutating 1 Es storage slot value in RocksDB changes the 59/59 root.
    evm_db
        .put_raw(&make_es_key(&addr, &slot_be), &mp_bin(&val_b))
        .unwrap();
    let after_slot_mut = Node115RootReport::from_state_file_and_evm_db(&full, &evm_db)
        .unwrap()
        .compute_state_root()
        .unwrap();
    assert_ne!(after_slot_mut, after_deleg_root);

    // Deleting 1 Ea account in RocksDB changes the 59/59 root.
    evm_db.delete_raw(&make_ea_key(&addr)).unwrap();
    let after_delete = Node115RootReport::from_state_file_and_evm_db(&full, &evm_db)
        .unwrap()
        .compute_state_root()
        .unwrap();
    assert_ne!(after_delete, after_slot_mut);
}

#[test]
fn evm_lt_hashes_sidecar_rejects_corrupt_and_non_regular_files_and_rebuilds_from_rocksdb() {
    let tmp = TempDir::new("sidecar");
    let home = DbHome::new(&tmp.path().join("live")).unwrap();
    let ckpt_dir = tmp.path().join("sidecar_dir");
    fs::create_dir_all(home.root()).unwrap();
    fs::create_dir_all(&ckpt_dir).unwrap();

    let owner = OwnedHome::<true>::new(home.root().to_string_lossy().into_owned());
    let evm_db = owner.open(RocksDbShard::EvmState, Some(1));
    evm_db
        .put_raw(&make_ea_key(&[0x33u8; 20]), &mp_map(&[]))
        .unwrap();

    let bufs = FullStateBuffers::new();
    let full = bufs.build_state();
    let expected_root = Node115RootReport::from_state_file_and_evm_db(&full, &evm_db)
        .unwrap()
        .compute_state_root()
        .unwrap();

    // 1. Corrupt lt_hashes.json rejected by read_lt_hashes_sidecar and healed via RocksDB rebuild.
    let sidecar_path = ckpt_dir.join("lt_hashes.json");
    fs::write(&sidecar_path, b"{\"accounts_hash\": truncated").unwrap();
    assert!(read_lt_hashes_sidecar(&ckpt_dir).is_err());

    let (report, save_res) =
        Node115RootReport::from_state_file_and_evm_checkpoint(&full, &ckpt_dir, &evm_db).unwrap();
    assert!(save_res.is_ok());
    assert_eq!(report.compute_state_root().unwrap(), expected_root);
    assert_eq!(
        read_lt_hashes_sidecar(&ckpt_dir).unwrap(),
        rebuild_evm_lt_hashes(&evm_db).unwrap()
    );

    // 2. Directory at lt_hashes.json rejected before open (0x422e76e is_file check); rebuild still succeeds,
    //    and diagnostic save failure does not abort the root report.
    let dir_case = tmp.path().join("dir_case");
    fs::create_dir_all(dir_case.join("lt_hashes.json")).unwrap();
    let err = read_lt_hashes_sidecar(&dir_case).unwrap_err();
    assert!(err.contains("missing file:"), "unexpected error: {err}");
    let (report_dir, save_err) =
        Node115RootReport::from_state_file_and_evm_checkpoint(&full, &dir_case, &evm_db).unwrap();
    assert!(save_err.is_err());
    assert_eq!(report_dir.compute_state_root().unwrap(), expected_root);
}

#[test]
fn persisted_ea_and_ec_take_different_messagepack_byte_paths() {
    // RE-009-i3910-checkpoint-audit. U256 at 0x3151e90 rejects an array
    // that the 32-byte code hash visitor at 0x3350c00 accepts.
    let address = [0x11; 20];
    let hash = [0xab; 32];
    let mut array = vec![0xdc, 0, 32];
    array.extend([0x41; 32]);
    let account = |field: &str, val| encode_account_row(&address, &mp_map(&[(mp_str(field), val)]));
    assert!(account("b", array.clone()).is_none());
    assert!(account("balance", mp_str(&"ab".repeat(32))).is_none());
    assert_eq!(
        &account("balance", mp_bin(&[0x41; 32])).unwrap()[20..52],
        &[0x41; 32]
    );
    assert_eq!(
        &account("code_hash", array.clone()).unwrap()[60..],
        &[0x41; 32]
    );
    array[2] = 33;
    array.push(0x42);
    assert!(account("c", array.clone()).is_none());
    // A failed 33rd u8 probe is dropped at 0x3d44f56. A remaining
    // 34th item still fails the outer rmp-serde length check.
    array[35] = 0xc0;
    assert_eq!(&account("c", array.clone()).unwrap()[60..], &[0x41; 32]);
    array[2] = 34;
    array.push(1);
    assert!(account("c", array).is_none());

    for prefix in ["", "0x"] {
        let text = format!("{prefix}{}", "aB".repeat(32));
        assert_eq!(&account("code_hash", mp_str(&text)).unwrap()[60..], &hash);
        let code = encode_contract_row(&hash, &mp_str(&format!("{prefix}5B6001"))).unwrap();
        assert_eq!(&code[32..], &[0x5b, 0x60, 1]);
    }
    for text in [
        "0X".to_owned() + &"ab".repeat(32),
        "a".repeat(63),
        "gx".repeat(32),
    ] {
        assert!(account("c", mp_str(&text)).is_none());
        assert!(encode_contract_row(&hash, &mp_str(&text)).is_none());
    }
    assert!(account("c", mp_str(&"00".repeat(31))).is_none());
    assert!(encode_contract_row(&hash, &mp_str("0xef01")).is_none());
    assert!(
        encode_contract_row(&hash, &mp_str(&("ef0101".to_owned() + &"00".repeat(20)))).is_none()
    );
    let code =
        encode_contract_row(&hash, &mp_str(&("ef0100".to_owned() + &"ab".repeat(20)))).unwrap();
    assert_eq!(&code[32..35], &[0xef, 1, 0]);
    assert_eq!(&code[35..], &[0xab; 20]);
}

#[test]
fn native_receipt_reopens_before_the_complete_root_check_and_removes_a_wrong_root() {
    use bincode_fork::ByteVec;
    use hl_node::gossip::NativeEvmCheckpointStore;
    use net_utils::{EvmKvsMsg, GreetingHash};
    use node_runtime::{
        Chain, EvmCheckpointHome, GossipStateRestore, NodeError, connections::AdmittedState,
    };
    use node115_abci::abci_hash::{
        ReductionNode, compute_linked_l1_digest, reduce_top_level_capture,
    };

    // The same synthetic full-state overlay as the checkpoint test. The
    // receiver supplies the actual EVM rows for slot 31 after closing the DB.
    struct Restore;
    impl GossipStateRestore for Restore {
        type Decoded = ();
        type State = LtHashes;

        fn decode(bytes: &[u8]) -> Option<(u64, ())> {
            let named = read_state_file(bytes).ok()?;
            let report = Node115RootReport::from_state_file(&named).ok()?;
            (bytes == NAMED_RMP).then_some((report.height(), ()))
        }

        fn build(&mut self, _: (), home: &EvmCheckpointHome, height: u64) -> (Chain, LtHashes) {
            let dir = PathBuf::from(home.directory(height));
            assert!(
                RocksDbShard::EvmState
                    .checkpoint_complete_marker_path(&dir)
                    .is_file()
            );
            let db = NativeShardKvStore::open(&dir, RocksDbShard::EvmState).unwrap();
            (Chain::Local, rebuild_evm_lt_hashes_from_kv(&db).unwrap())
        }

        fn capture(&mut self, state: &LtHashes) -> ReductionNode {
            let report = Node115RootReport::from_state_file_extended_with_evm_lt_hashes(
                &FullStateBuffers::new().build_state(),
                Some(state),
            )
            .unwrap();
            let slots = report
                .slots()
                .map(|s| s.capture.unwrap().clone())
                .collect::<Vec<_>>();
            ReductionNode::Nested(reduce_top_level_capture(slots.try_into().unwrap()))
        }
    }

    let addr = [0x11; 20];
    let balance = [0x37; 32];
    let hash = [0xab; 32];
    let mut expected = LtHashes::default();
    // Independent #115 preimages at 0x3c29090 and 0x3c29210.
    expected
        .accounts_hash
        .mix_in(&[addr.as_slice(), &balance, &7u64.to_be_bytes(), &hash].concat());
    expected
        .contracts_hash
        .mix_in(&[hash.as_slice(), &[0x5b, 0x60, 1]].concat());
    let report = Node115RootReport::from_state_file_extended_with_evm_lt_hashes(
        &FullStateBuffers::new().build_state(),
        Some(&expected),
    )
    .unwrap();
    let root = report.compute_state_root().unwrap();
    let height = report.height();
    let tree = TempDir::new("receipt-root");
    let home = EvmCheckpointHome(tree.path().to_str().unwrap().to_owned());
    let dir = PathBuf::from(home.directory(height));
    let receive = |text: &str| {
        let admitted = AdmittedState {
            height,
            serialized_state: ByteVec(NAMED_RMP.to_vec()),
            hash: Box::new(GreetingHash::Maps {
                first: [0; 32],
                last: root,
                left: vec![],
                right: vec![],
            }),
            l1_hash: compute_linked_l1_digest(NAMED_RMP, &root),
            abci_digest: root,
        };
        let account = mp_map(&[
            (mp_str("balance"), mp_bin(&balance)),
            (mp_str("nonce"), mp_u64(7)),
            (mp_str("c"), mp_str(&("0x".to_owned() + &"aB".repeat(32)))),
        ]);
        let mut invalid = vec![0x81, 0xa1, b'b', 0xdc, 0, 32];
        invalid.extend([0x41; 32]);
        let mut pages = [
            EvmKvsMsg::Batch(vec![
                (ByteVec(make_ea_key(&addr)), ByteVec(account)),
                (ByteVec(make_ea_key(&[0x22; 20])), ByteVec(invalid)),
                (ByteVec(make_ec_key(&hash)), ByteVec(mp_str(text))),
            ]),
            EvmKvsMsg::Done,
        ]
        .into_iter();
        home.restore_admitted(
            admitted,
            |_| Ok(pages.next().unwrap()),
            Chain::Local,
            &mut NativeEvmCheckpointStore::new(&home).unwrap(),
            &mut Restore,
        )
    };
    assert_eq!(receive("0x5B6001").unwrap().state, expected);
    assert!(dir.is_dir());
    assert!(matches!(
        receive("0x5B6002"),
        Err(NodeError::AbciDigestMismatch { .. })
    ));
    assert!(!dir.exists());
    assert_eq!(receive("5b6001").unwrap().state, expected);
}
