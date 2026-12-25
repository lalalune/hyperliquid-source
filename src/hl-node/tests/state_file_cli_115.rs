//! End-to-end CLI verification for complete canonical #115 `.rmp` state files
//! (`RE-009-node115-abci-named-checkpoint/{populated.rmp,alternate.rmp}`) across
//! `check-reachability` and `translate-abci-state`, with both `lt_hashes.json`
//! and native RocksDB 8.1.1 `EvmState` pairing plus fail-closed negative controls.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use hl_node::checkpoint_root::{
    Node115RootReport,
    evm_db_lt_hashes::{encode_lt_hashes_sidecar, rebuild_evm_lt_hashes_from_kv},
};
use node115_abci::state::state_file::read_state_file;
use node115_db::{
    db_hub::DbKind,
    rocks_db::{DbWriteBatchOp, RocksDbShard, ShardKvStore},
};
use node115_rocksdb_checkpoint::NativeShardKvStore;

const POPULATED_RMP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
);
const ALTERNATE_RMP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp"
);
const PARTIAL_RMP: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-closure/named-checkpoint/index-values.rmp"
);

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir()
            .join(format!("hl-state-file-cli-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(dir)
        .env("HOME", dir)
        .args(["--chain", "Testnet"])
        .args(args)
        .output()
        .unwrap()
}

fn mp_bin(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc4, bytes.len() as u8];
    out.extend_from_slice(bytes);
    out
}

fn seed_native_evm_db(dir: &Path) -> node115_abci::lt_hash::LtHashes {
    let mut kv = NativeShardKvStore::open(dir, RocksDbShard::EvmState).unwrap();
    let addr = [0x11u8; 20];
    let code_hash = [0x9au8; 32];
    let mut slot_be = [0u8; 32];
    slot_be[31] = 0x07;
    let mut storage_val = [0u8; 32];
    storage_val[0] = 0xde;
    storage_val[31] = 0xad;

    let mut ea_key = DbKind::EvmStateAccounts.prefix_bytes().to_vec();
    ea_key.extend_from_slice(&addr);
    let mut ec_key = DbKind::EvmStateContracts.prefix_bytes().to_vec();
    ec_key.extend_from_slice(&code_hash);
    let mut es_key = DbKind::EvmStateStorage.prefix_bytes().to_vec();
    es_key.extend_from_slice(&addr);
    es_key.extend_from_slice(&slot_be);

    // #115 MessagePack encodings: empty map for default AccountInfo, bin for contract & storage.
    let ea_val = vec![0x80];
    let ec_val = mp_bin(&[0x60, 0x80, 0x60, 0x40, 0x52, 0x00]);
    let es_val = mp_bin(&storage_val);

    kv.write_batch(&[
        DbWriteBatchOp::Put { cf: "default".into(), key: ea_key, value: ea_val },
        DbWriteBatchOp::Put { cf: "default".into(), key: ec_key, value: ec_val },
        DbWriteBatchOp::Put { cf: "default".into(), key: es_key, value: es_val },
    ])
    .unwrap();
    rebuild_evm_lt_hashes_from_kv(&kv).unwrap()
}

fn format_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn check_reachability_reduces_59_slots_from_paired_sidecar_and_native_rocksdb() {
    let db_dir = Dir::new("rocksdb-pair");
    let lt_hashes = seed_native_evm_db(&db_dir.0);
    fs::write(db_dir.0.join("abci_state.rmp"), POPULATED_RMP).unwrap();

    let state = read_state_file(POPULATED_RMP).unwrap();
    let expected_root = format_hex_32(
        &Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&state, Some(&lt_hashes))
            .unwrap()
            .compute_state_root()
            .unwrap(),
    );

    // 1. Paired native RocksDB EvmState (no lt_hashes.json present).
    let out = run_cli(&db_dir.0, &["check-reachability", "abci_state.rmp"]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("check-reachability ok:"), "{stdout}");
    assert!(stdout.contains("chain=Testnet"), "{stdout}");
    assert!(stdout.contains("height=14"), "{stdout}");
    assert!(stdout.contains("extended_inputs=59/59 locus_inputs=16/16"), "{stdout}");
    assert!(stdout.contains("evm_lt_hashes=EvmState"), "{stdout}");
    assert!(stdout.contains(&format!("abci_root={expected_root}")), "{stdout}");

    // 2. Paired lt_hashes.json sidecar (no EvmState directory).
    let sidecar_dir = Dir::new("sidecar-pair");
    fs::write(sidecar_dir.0.join("abci_state.rmp"), POPULATED_RMP).unwrap();
    fs::write(
        sidecar_dir.0.join("lt_hashes.json"),
        encode_lt_hashes_sidecar(&lt_hashes).unwrap(),
    )
    .unwrap();
    let out = run_cli(&sidecar_dir.0, &["check-reachability", "abci_state.rmp"]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("evm_lt_hashes=lt_hashes.json"), "{stdout}");
    assert!(stdout.contains(&format!("abci_root={expected_root}")), "{stdout}");

    // 3. Modifying the decoded canonical checkpoint (bumping height 14 -> 15) and
    //    re-encoding produces a distinct valid 59/59 #115 state root.
    let mut bumped = node115_abci::state::named_checkpoint_typed::decode_named_checkpoint(POPULATED_RMP).unwrap();
    bumped.locus.ctx.height += 1;
    let bumped_bytes = bumped.encode().unwrap();
    let alt_dir = Dir::new("bumped-pair");
    fs::write(alt_dir.0.join("abci_state.rmp"), &bumped_bytes).unwrap();
    fs::write(
        alt_dir.0.join("lt_hashes.json"),
        encode_lt_hashes_sidecar(&lt_hashes).unwrap(),
    )
    .unwrap();
    let alt_state = read_state_file(&bumped_bytes).unwrap();
    let alt_root = format_hex_32(
        &Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&alt_state, Some(&lt_hashes))
            .unwrap()
            .compute_state_root()
            .unwrap(),
    );
    assert_ne!(alt_root, expected_root);
    let out = run_cli(&alt_dir.0, &["check-reachability", "abci_state.rmp"]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("height=15"), "{stdout}");
    assert!(stdout.contains(&format!("abci_root={alt_root}")), "{stdout}");

    // 4. alternate.rmp has a non-finite float scalar that root_inputs refuses fail-closed.
    let nonfinite_dir = Dir::new("alternate-nonfinite");
    fs::write(nonfinite_dir.0.join("abci_state.rmp"), ALTERNATE_RMP).unwrap();
    fs::write(
        nonfinite_dir.0.join("lt_hashes.json"),
        encode_lt_hashes_sidecar(&lt_hashes).unwrap(),
    )
    .unwrap();
    let out = run_cli(&nonfinite_dir.0, &["check-reachability", "abci_state.rmp"]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
}

#[test]
fn check_reachability_fails_closed_without_evm_lt_hashes_or_on_corrupt_sidecar() {
    // Unpaired populated.rmp decodes 58/59 slots and refuses to fabricate slot 31.
    let unpaired = Dir::new("unpaired");
    fs::write(unpaired.0.join("abci_state.rmp"), POPULATED_RMP).unwrap();
    let out = run_cli(&unpaired.0, &["check-reachability", "abci_state.rmp"]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stdout.contains("extended_inputs=58/59 extended_locus_inputs=16/16"), "{stdout}");
    assert!(!stdout.contains("abci_root="), "{stdout}");
    assert!(stderr.contains("slot 31 (hyper_evm) requires paired lt_hashes.json or EvmState"), "{stderr}");

    // Corrupted lt_hashes.json fails closed immediately.
    let corrupt = Dir::new("corrupt-sidecar");
    fs::write(corrupt.0.join("abci_state.rmp"), POPULATED_RMP).unwrap();
    fs::write(corrupt.0.join("lt_hashes.json"), b"{not valid json").unwrap();
    let out = run_cli(&corrupt.0, &["check-reachability", "abci_state.rmp"]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("check-reachability failed:"), "{stderr}");
}

#[test]
fn translate_abci_state_decodes_complete_rmp_and_refuses_invalid_inputs() {
    let dir = Dir::new("translate");
    let lt_hashes = seed_native_evm_db(&dir.0);
    fs::write(dir.0.join("populated.rmp"), POPULATED_RMP).unwrap();

    let state = read_state_file(POPULATED_RMP).unwrap();
    let expected_root = format_hex_32(
        &Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&state, Some(&lt_hashes))
            .unwrap()
            .compute_state_root()
            .unwrap(),
    );

    // Complete .rmp with paired EvmState RocksDB.
    let out = run_cli(&dir.0, &["translate-abci-state", "populated.rmp", "out.json"]);
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("translate-abci-state ok: chain=Testnet height=14 out=out.json"), "{stdout}");
    let doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.0.join("out.json")).unwrap()).unwrap();
    assert_eq!(doc["format"], "node115_named_checkpoint_rmp");
    assert_eq!(doc["chain"], "Testnet");
    assert_eq!(doc["height"], 14);
    assert_eq!(doc["exchange_fields"], 58);
    assert_eq!(doc["locus_fields"], 16);
    assert_eq!(doc["extended_root_slots"], 59);
    assert_eq!(doc["evm_lt_hashes_source"], "EvmState");
    assert_eq!(doc["abci_root"], expected_root);
    assert_eq!(doc["counts"]["locus_ust"], 3);
    assert_eq!(doc["counts"]["multi_sig_users"], 1);

    // Unpaired .rmp translates with abci_root = null (never fabricated).
    let unpaired = Dir::new("translate-unpaired");
    fs::write(unpaired.0.join("populated.rmp"), POPULATED_RMP).unwrap();
    let out = run_cli(&unpaired.0, &["translate-abci-state", "populated.rmp", "out.json"]);
    assert!(out.status.success(), "{out:?}");
    let doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(unpaired.0.join("out.json")).unwrap()).unwrap();
    assert_eq!(doc["extended_root_slots"], 58);
    assert!(doc["evm_lt_hashes_source"].is_null());
    assert!(doc["abci_root"].is_null());

    // Negative controls: partial fixture, truncated bytes, JSON name, corrupt sidecar.
    let neg = Dir::new("translate-neg");
    fs::write(neg.0.join("partial.rmp"), PARTIAL_RMP).unwrap();
    fs::write(neg.0.join("trunc.rmp"), &POPULATED_RMP[..POPULATED_RMP.len() - 1]).unwrap();
    fs::write(neg.0.join("wrong.json"), POPULATED_RMP).unwrap();
    for bad in ["partial.rmp", "trunc.rmp", "wrong.json"] {
        let out_name = format!("{bad}.out.json");
        let out = run_cli(&neg.0, &["translate-abci-state", bad, &out_name]);
        assert_eq!(out.status.code(), Some(4), "{bad}: {out:?}");
        assert!(out.stdout.is_empty(), "{bad}: {out:?}");
        assert!(!neg.0.join(&out_name).exists(), "{bad} wrote output");
    }
    let bad_sidecar = Dir::new("translate-bad-sidecar");
    fs::write(bad_sidecar.0.join("populated.rmp"), POPULATED_RMP).unwrap();
    fs::write(bad_sidecar.0.join("lt_hashes.json"), b"bad").unwrap();
    let out = run_cli(&bad_sidecar.0, &["translate-abci-state", "populated.rmp", "out.json"]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(!bad_sidecar.0.join("out.json").exists());
}
