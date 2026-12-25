#![cfg(unix)]
//! INFERRED #115 RE-012-peer-ingress. Canonical named native snapshots,
//! synthetic signers and loopback traffic. Never open an engine or public port.
#[path = "qc_cluster/named.rs"]
mod named;
mod node_processes;
#[path = "verify_gossip/replay.rs"]
mod replay;
#[path = "verify_gossip/clock.rs"]
mod clock;

use global_constants::ChainName;
use hl_node::{
    client_block_sync::{client_block_digest, encode_client_blocks_reply},
    engine::format_hex_32,
};
use net_utils::gossip::BroadcastGroup;
use node_processes::{Dir, frame, greeting, qc_cluster::TestCluster, read_frame};
use node115_abci::state::{
    named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint},
    state_records::User,
};
use node115_client_block_success::Client;
use node115_replay_wire_encoder::encode_replay_block;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

const DOC: &[u8] = include_bytes!("../../../artifacts/node/115/node_metadata.json");
const POPULATED: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
);
const ALT: &[u8] = include_bytes!(
    "../../../research/work-items/RE-009-node115-abci-named-checkpoint/alternate.rmp"
);

fn setup(label: &str) -> (Dir, NamedCheckpoint, TestCluster, Ipv4Addr) {
    let dir = Dir::new(label);
    // Give the emulated Linux process a HOME outside the input directory.
    // Rosetta creates its own cache under HOME before Rust main runs.
    fs::create_dir(dir.0.join("trusted")).unwrap();
    // The peers use the fixed ports 4001 and 4002, so tests that run at the
    // same time each need an address of their own.
    #[cfg(target_os = "linux")]
    let ip = {
        static NEXT: AtomicU8 = AtomicU8::new(17);
        node_processes::ip(NEXT.fetch_add(1, Ordering::Relaxed))
    };
    #[cfg(not(target_os = "linux"))]
    let ip = Ipv4Addr::LOCALHOST;
    let cfg = json!({"chain":"Mainnet","try_new_peers":false,"split_client_blocks":false,"root_node_ips":[{"Ip":ip}]});
    fs::write(dir.0.join("override_gossip_config.json"), cfg.to_string()).unwrap();
    fs::write(dir.0.join("trusted/node_metadata.json"), DOC).unwrap();
    let (state, cluster) = named::checkpoint(POPULATED);
    (dir, state, cluster, ip)
}
fn cmd(dir: &Dir) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    c.current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            "Mainnet",
            "run-non-validator",
            "--verify-gossip",
            "trusted/state.rmp",
        ])
        .stderr(Stdio::piped())
        .stdout(Stdio::piped());
    c
}
fn fails(out: Output, code: i32, expected: &str) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(code), "{err}");
    assert!(out.stdout.is_empty());
    assert!(err.contains(expected), "{err}");
}

// The three synthetic records supplied at materialization by
// RE-009-node115-abci-named-checkpoint/verify.py::records.
fn sidecar() -> Value {
    let lane = |i: u64| {
        json!({
            "hash": (0..2048).map(|n| (n * 17 + i * 83 + 13) % 256).collect::<Vec<_>>(),
            "n_elements": 5 + i,
            "n_bytes": 0x0102_0304_0506_0708_u64 + i
        })
    };
    json!({"accounts_hash":lane(0), "contracts_hash":lane(1), "storage_hash":lane(2)})
}

fn inspect_root(dir: &Dir, chain: ChainName) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            chain.name(),
            "check-reachability",
            "trusted/state.rmp",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let line = String::from_utf8(out.stdout).unwrap();
    let root = line
        .split_whitespace()
        .find_map(|word| word.strip_prefix("abci_root="))
        .unwrap_or_else(|| panic!("{line} {}", String::from_utf8_lossy(&out.stderr)));
    assert!(line.contains("network_root_verified=false"));
    assert!(
        line.contains("extended_inputs=59/59 locus_inputs=16/16"),
        "{line}"
    );
    assert!(hl_node::engine::parse_hex_32(root).is_some(), "{line}");
    println!("reconstructed {chain:?} {root}");
    root.to_owned()
}

#[test]
fn paired_root_requires_the_exact_state_and_three_external_evm_records() {
    let (dir, mut base, _, _) = setup("named-root");
    let file = dir.0.join("trusted/state.rmp");
    let cache = dir.0.join("trusted/lt_hashes.json");
    let check = |root: &str| {
        cmd(&dir)
            .args(["--checkpoint-root", root, "--dry-run"])
            .output()
            .unwrap()
    };
    fs::write(&file, base.encode().unwrap()).unwrap();
    fails(check("01"), 2, "checkpoint-root");
    fails(check(&"01".repeat(32)), 4, "lt_hashes.json");
    let original = sidecar().to_string();
    fs::write(&cache, &original).unwrap();
    fs::write(&file, POPULATED).unwrap();
    inspect_root(&dir, ChainName::Testnet);
    // The alternate named writer input preserves 0x7ff0000000000001.
    // Root projection deliberately accepts only finite scalar values.
    fs::write(&file, ALT).unwrap();
    fails(
        Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args([
                "--chain",
                "Mainnet",
                "check-reachability",
                "trusted/state.rmp",
            ])
            .output()
            .unwrap(),
        4,
        "max_order_distance_from_anchor",
    );
    fs::write(&file, base.encode().unwrap()).unwrap();
    let root = inspect_root(&dir, ChainName::Mainnet);
    let out = check(&root);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("checkpoint_root_checked=true"));
    let at = |index: &str| {
        cmd(&dir)
            .args([
                "--dry-run",
                "--gossip-release",
                index,
                "--checkpoint-root",
                &root,
            ])
            .output()
            .unwrap()
    };
    assert!(at("115").status.success());
    fails(at("116"), 4, "invalid index: 115 != 116");
    fails(at("active"), 2, "numeric");
    fails(
        cmd(&dir)
            .args(["--dry-run", "--gossip-release", "116"])
            .output()
            .unwrap(),
        4,
        "--checkpoint-root",
    );
    fails(check(&"01".repeat(32)), 4, "checkpoint root mismatch");
    for lane in ["accounts_hash", "contracts_hash", "storage_hash"] {
        let mut modified = sidecar();
        modified[lane]["hash"][17] = json!(13);
        let bytes = modified.to_string();
        fs::write(&cache, &bytes).unwrap();
        fails(check(&root), 4, "checkpoint root mismatch");
        assert_eq!(fs::read_to_string(&cache).unwrap(), bytes);
    }
    fs::write(&cache, "{}").unwrap();
    fails(check(&root), 4, "lt_hashes.json");
    fs::write(&cache, &original).unwrap();
    base.c_staking.self_delegation_requirement.0 ^= 1;
    fs::write(&file, base.encode().unwrap()).unwrap();
    fails(check(&root), 4, "checkpoint root mismatch");
    assert_eq!(fs::read_to_string(cache).unwrap(), original);
    assert_eq!(fs::read_dir(dir.0.join("trusted")).unwrap().count(), 3);
}

#[test]
fn paired_native_shard_verifies_without_a_cache_and_rejects_stale_inputs() {
    use hl_node::checkpoint_root::evm_db_lt_hashes as evm;
    use node115_db::rocks_db::RocksDbShard::EvmState;
    use node115_rocksdb_checkpoint::NativeShardKvStore;
    use std::os::unix::fs::symlink;

    let (dir, state, _, _) = setup("named-native-shard");
    let home = dir.0.join("trusted");
    let db_dir = home.join(EvmState.dir_name());
    let cache = home.join("lt_hashes.json");
    fs::write(home.join("state.rmp"), state.encode().unwrap()).unwrap();
    let mut db = NativeShardKvStore::open(&home, EvmState).unwrap();
    db.put_page([
        ([b"Ea".as_slice(), &[1; 20]].concat(), vec![0x80]),
        ([b"Ec".as_slice(), &[2; 32]].concat(), vec![0xc4, 1, 0x60]),
        (
            [b"Es".as_slice(), &[3; 52]].concat(),
            [&[0xc4, 32][..], &[4; 32]].concat(),
        ),
    ])
    .unwrap();
    let hashes = evm::rebuild_evm_lt_hashes_from_kv(&db).unwrap();
    drop(db);
    let files = || {
        fs::read_dir(&db_dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let modified = path.metadata().unwrap().modified().unwrap();
                let bytes = fs::read(&path).unwrap();
                (path, (modified, bytes))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let before = files();
    let root = inspect_root(&dir, ChainName::Mainnet);
    let check = |pin: &str| {
        cmd(&dir)
            .args(["--checkpoint-root", pin, "--dry-run"])
            .output()
            .unwrap()
    };
    let valid = check(&root);
    assert!(valid.status.success(), "{valid:?}");
    assert!(String::from_utf8_lossy(&valid.stderr).contains("checkpoint_root_checked=true"));
    fails(check(&"01".repeat(32)), 4, "checkpoint root mismatch");
    assert!(!cache.exists());
    assert!(files() == before, "native inspection changed RocksDB");

    let cached = evm::encode_lt_hashes_sidecar(&hashes).unwrap();
    fs::write(&cache, &cached).unwrap();
    assert!(check(&root).status.success());
    assert_eq!(root, inspect_root(&dir, ChainName::Mainnet));
    let current = db_dir.join("CURRENT");
    let saved = home.join("saved-current");
    fs::rename(&current, &saved).unwrap();
    fails(check(&root), 4, "paired EvmState");
    assert!(!current.exists());
    symlink(&saved, &current).unwrap();
    fails(check(&root), 4, "paired EvmState");
    fs::remove_file(&current).unwrap();
    fs::rename(&saved, &current).unwrap();

    let mut db = NativeShardKvStore::open(&home, EvmState).unwrap();
    db.put_page([([b"Ea".as_slice(), &[5; 20]].concat(), vec![0x80])])
        .unwrap();
    drop(db);
    // #115 selects a well-formed cache during offline inspection.
    // The additional consistency check belongs to gossip admission only.
    assert_eq!(root, inspect_root(&dir, ChainName::Mainnet));
    fails(check(&root), 4, "lt_hashes.json disagrees");
    assert_eq!(fs::read(&cache).unwrap(), cached);
    fs::remove_file(&cache).unwrap();
    fails(check(&root), 4, "checkpoint root mismatch");
    assert!(!cache.exists());
    let mut db = NativeShardKvStore::open(&home, EvmState).unwrap();
    db.put_page([(b"Ex".to_vec(), vec![0x80])]).unwrap();
    drop(db);
    fails(check(&root), 4, "unsupported EVM checkpoint row");
    assert!(!dir.0.join("data").exists());
}

#[test]
fn canonical_checkpoint_admission_is_read_only_and_fail_closed() {
    let (dir, base, _, _) = setup("named-admit");
    let file = dir.0.join("trusted/state.rmp");
    for bytes in [POPULATED, ALT] {
        let original = decode_named_checkpoint(bytes).unwrap();
        assert_eq!(original.encode().unwrap(), bytes);
        fs::write(&file, bytes).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args([
                "--chain",
                original.locus.chn.name(),
                "check-reachability",
                "trusted/state.rmp",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4));
        let line = String::from_utf8_lossy(&out.stdout);
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(!line.contains("abci_root="));
        if bytes == ALT {
            assert!(error.contains("max_order_distance_from_anchor"), "{error}");
        } else {
            assert!(
                line.contains(
                    "canonical_named=true height=14 round=15 fork_version=12 fork_round=13"
                ),
                "{line}"
            );
            assert!(error.contains("requires paired lt_hashes.json"), "{error}");
        }
        assert_eq!(fs::read(&file).unwrap(), bytes);
        println!(
            "canonical bytes={} chain={:?} height={} round={} pair={:?}",
            bytes.len(),
            original.locus.chn,
            original.locus.ctx.height,
            original.locus.ctx.round,
            original.locus.ctx.hardfork
        );
    }
    let bytes = base.encode().unwrap();
    fs::write(&file, &bytes).unwrap();
    fs::write(dir.0.join("wrong.json"), &bytes).unwrap();
    let standalone = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hl-node"));
        c.current_dir(&dir.0).env("HOME", &dir.0).args([
            "--chain",
            "Mainnet",
            "run-non-validator",
            "--dry-run",
        ]);
        c
    };
    fails(
        standalone()
            .args(["--verify-gossip", "wrong.json"])
            .output()
            .unwrap(),
        4,
        ".rmp",
    );
    fails(
        standalone()
            .args(["--tip-digest", &"01".repeat(32)])
            .output()
            .unwrap(),
        2,
        "verify-gossip",
    );
    let out = cmd(&dir).arg("--dry-run").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("checkpoint_round=50 hardfork=[109, 50]"),
        "{err}"
    );
    for args in [
        vec!["--observe-gossip", "status"],
        vec!["--sync-gossip", "1"],
        vec!["--data-dir", "data"],
        vec!["--tip-digest", "short"],
        vec!["--serve-info"],
    ] {
        fails(
            cmd(&dir).args(args).arg("--dry-run").output().unwrap(),
            2,
            "",
        );
    }
    for damaged in [
        bytes[..bytes.len() - 1].to_vec(),
        [bytes.as_slice(), &[0]].concat(),
    ] {
        fs::write(&file, damaged).unwrap();
        fails(
            cmd(&dir).arg("--dry-run").output().unwrap(),
            4,
            "admission failed",
        );
    }
    for (kind, reason) in [
        (0, "chain mismatch"),
        (1, "hardfork version"),
        (2, "missing checkpoint"),
        (3, "missing checkpoint"),
        (4, "outside the fork"),
        (5, "tip-digest"),
        (6, "signer profiles"),
        (7, "history exceeds the tip"),
        (8, "EmptySchedule"),
        (9, "missing checkpoint stake history"),
    ] {
        let mut state = base.clone();
        match kind {
            0 => state.locus.chn = ChainName::Testnet,
            1 => state.locus.ctx.hardfork.version = 119,
            2 => state.c_staking.stakes.epoch_values.round_to_val.clear(),
            3 => state
                .c_staking
                .jailed_signers
                .epoch_values
                .round_to_val
                .clear(),
            4 => state.locus.ctx.round = 49,
            5 => state.locus.ctx.round = 51,
            6 => state.c_staking.validator_to_profile.clear(),
            7 => {
                state
                    .c_staking
                    .jailed_signers
                    .epoch_values
                    .round_to_val
                    .insert(51, BTreeSet::new());
            }
            8 => {
                let signers = state
                    .c_staking
                    .validator_to_profile
                    .values()
                    .map(|p| p.signer)
                    .collect();
                state
                    .c_staking
                    .jailed_signers
                    .epoch_values
                    .round_to_val
                    .insert(50, signers);
            }
            _ => state
                .c_staking
                .stakes
                .epoch_values
                .round_to_val
                .get_mut(&50)
                .unwrap()
                .validator_to_stake
                .clear(),
        }
        fs::write(&file, state.encode().unwrap()).unwrap();
        fails(cmd(&dir).arg("--dry-run").output().unwrap(), 4, reason);
    }
    fs::write(&file, &bytes).unwrap();
    fs::remove_file(dir.0.join("trusted/node_metadata.json")).unwrap();
    fails(
        cmd(&dir).arg("--dry-run").output().unwrap(),
        4,
        "node_metadata.json",
    );
    assert_eq!(fs::read(&file).unwrap(), bytes);
    assert_eq!(fs::read_dir(dir.0.join("trusted")).unwrap().count(), 1);
    assert!(!dir.0.join("data").exists());
}
fn accept(peer: &TcpListener) -> TcpStream {
    peer.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match peer.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                return s;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("expected connection: {e}"),
        }
    }
}
fn send(
    peer: &TcpListener,
    rpc: &TcpListener,
    cmd: &mut Command,
    c: &Client,
) -> (std::process::Child, TcpStream) {
    let child = cmd.spawn().unwrap();
    // The synthetic context time is January 2024. A matching status
    // can permit startup but never replaces the following client proof.
    let mut status = accept(rpc);
    assert_eq!(read_frame(&mut status), frame(&[2]));
    status
        .write_all(&frame(&[2, 1, 11, 14, 109, 50, 0]))
        .unwrap();
    drop(status);
    let mut s = accept(peer);
    assert_eq!(
        read_frame(&mut s),
        frame(&greeting(false, BroadcastGroup::Default))
    );
    s.write_all(&frame(&[3])).unwrap();
    s.write_all(&frame(
        &encode_replay_block(&c.block, Some(&c.attachments)).unwrap(),
    ))
    .unwrap();
    (child, s)
}
fn row(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let row: Value = serde_json::from_slice(&out.stdout).unwrap();
    println!("{row}");
    assert_eq!(row["kind"], "verified_batch");
    assert_eq!(row["batch_verified"], true);
    assert_eq!(row["executed"], false);
    assert_eq!(row["network_root_verified"], false);
    row
}
#[test]
fn signed_named_checkpoint_queries_status_before_asking_for_a_stream() {
    let (dir, mut state, _, ip) = setup("named-status");
    let time = node115_client_block_success::admit_timestamp(1_735_689_600, 0).unwrap();
    state.locus.ctx.time.packed_date = time.packed_date as i32;
    state.locus.ctx.time.seconds = time.second_of_day;
    state.locus.ctx.time.nanos = time.nanoseconds;
    state.scalars[1] = Some(node115_abci::state::state_scalars::Scalar::None);
    let file = dir.0.join("trusted/state.rmp");
    let bytes = state.encode().unwrap();
    fs::write(&file, &bytes).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    let listener = TcpListener::bind((ip, 4001)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let launch = || cmd(&dir).args(["--gossip-release", "115"]).spawn().unwrap();
    let child = launch();
    let mut request = accept(&rpc);
    assert_eq!(read_frame(&mut request), frame(&[2]));
    // hardfork_height 12 is above checkpoint height 11 even on the same pair.
    request
        .write_all(&frame(&[2, 1, 12, 12, 109, 50, 0]))
        .unwrap();
    drop(request);
    fails(child.wait_with_output().unwrap(), 4, "stale hardfork");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read(&file).unwrap(), bytes);
    state.scalars[1] = Some(node115_abci::state::state_scalars::Scalar::U64(11));
    fs::write(&file, state.encode().unwrap()).unwrap();
    fails(launch().wait_with_output().unwrap(), 4, "scheduled freeze");
    assert_eq!(
        rpc.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn signed_native_snapshot_verifies_gap_then_checks_an_explicit_nonzero_tip() {
    let (dir, mut state, c, ip) = setup("named-wire");
    let file = dir.0.join("trusted/state.rmp");
    let peer = TcpListener::bind((ip, 4001)).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    let (clients, qc) = c.build_qc_chain(
        c.genesis_qc(),
        vec![vec![b"one".to_vec()], vec![b"two".to_vec()]],
        &[0, 1, 2, 3, 4],
    );
    let bytes = state.encode().unwrap();
    fs::write(&file, &bytes).unwrap();
    let cache = dir.0.join("trusted/lt_hashes.json");
    fs::write(&cache, sidecar().to_string()).unwrap();
    let pinned = inspect_root(&dir, ChainName::Mainnet);
    // A bad operator pin must stop a real launch before it dials.
    fails(
        cmd(&dir)
            .args(["--checkpoint-root", &"ab".repeat(32)])
            .output()
            .unwrap(),
        4,
        "checkpoint root mismatch",
    );
    peer.set_nonblocking(true).unwrap();
    assert_eq!(
        peer.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    for fault in ["signature", "signer", "valid"] {
        let mut input = state.clone();
        if fault == "signer" {
            for (n, profile) in input
                .c_staking
                .validator_to_profile
                .values_mut()
                .enumerate()
            {
                profile.signer = User([n as u8 + 1; 20]);
            }
        }
        fs::write(&file, input.encode().unwrap()).unwrap();
        let mut launch = cmd(&dir);
        if fault != "signer" {
            launch.args(["--checkpoint-root", &pinned]);
        }
        let (child, live) = send(&peer, &rpc, &mut launch, &clients[1]);
        let mut rpc = accept(&rpc);
        assert_eq!(read_frame(&mut rpc), frame(&[0, 51, 51]));
        let mut parent = clients[0].clone();
        if fault == "signature" {
            parent.block.signature.limbs[0] ^= 1;
        }
        rpc.write_all(&frame(&encode_client_blocks_reply(&[&parent]).unwrap()))
            .unwrap();
        drop((rpc, live));
        let out = child.wait_with_output().unwrap();
        if fault != "valid" {
            fails(out, 4, "NV admission");
            continue;
        }
        let data = row(out);
        assert_eq!(data["matched_checkpoint_root"], pinned);
        assert_eq!(data["blocks"], 2);
        assert_eq!(data["checkpoint_height"], 11);
        assert_eq!(data["first_round"], 51);
        assert_eq!(data["last_round"], 52);
        assert_eq!(
            data["last_block_digest"],
            format_hex_32(&client_block_digest(&clients[1].block.header))
        );
    }
    assert_eq!(fs::read(&file).unwrap(), bytes);
    state.locus.ctx.height = 13;
    state.locus.ctx.round = 52;
    let bytes = state.encode().unwrap();
    fs::write(&file, &bytes).unwrap();
    let (next, _) = c.build_qc_chain(qc, vec![vec![]], &[0, 1, 2, 3, 4]);
    for idx in [0, 1] {
        let digest = format_hex_32(&client_block_digest(&clients[idx].block.header));
        let (child, live) = send(
            &peer,
            &rpc,
            cmd(&dir).args(["--tip-digest", &digest]),
            &next[0],
        );
        drop(live);
        let out = child.wait_with_output().unwrap();
        if idx == 0 {
            fails(out, 4, "checkpoint digest");
        } else {
            assert_eq!(row(out)["last_round"], 53);
        }
    }
    assert_eq!(fs::read(&file).unwrap(), bytes);
    assert_eq!(fs::read_dir(dir.0.join("trusted")).unwrap().count(), 3);
    assert_eq!(fs::read_to_string(cache).unwrap(), sidecar().to_string());
    assert_eq!(
        fs::read(dir.0.join("trusted/node_metadata.json")).unwrap(),
        DOC
    );
    assert!(!dir.0.join("data").exists());
}

// INFERRED #115 RE-012-peer-ingress. A pinned root allows the first
// post-fork QC to supply the parent digest at 0x4facdd8. Re-sign the
// entire following block and proof after each change to the parent QC.
#[test]
fn post_fork_root_requires_a_valid_first_certificate_and_preserves_explicit_pins() {
    let (dir, mut state, cluster, ip) = setup("native-root-qc");
    let path = dir.0.join("trusted/state.rmp");
    let ctx = &mut state.locus.ctx;
    ctx.height = 13;
    ctx.round = 52;
    let original = state.encode().unwrap();
    fs::write(&path, &original).unwrap();
    fs::write(dir.0.join("trusted/lt_hashes.json"), sidecar().to_string()).unwrap();
    let pinned = inspect_root(&dir, ChainName::Mainnet);
    let all = &[0, 1, 2, 3, 4];
    let (history, qc) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![], vec![]], all);
    let expected = format_hex_32(&client_block_digest(&history[1].block.header));
    let peer = TcpListener::bind((ip, 4001)).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    fails(
        cmd(&dir).arg("--dry-run").output().unwrap(),
        4,
        "tip-digest",
    );
    for case in [
        "bad-vote",
        "missing-quorum",
        "zero",
        "explicit-mismatch",
        "explicit",
        "certified",
    ] {
        let mut parent = qc.clone();
        let mut launch = cmd(&dir);
        launch.args(["--checkpoint-root", &pinned]);
        match case {
            "bad-vote" => parent.votes[0].signature.limbs[0] ^= 1,
            "missing-quorum" => parent.votes.truncate(1),
            "zero" => parent = cluster.make_qc(52, 51, 50, [0; 32], all),
            "explicit-mismatch" => {
                launch.args(["--tip-digest", &"4b".repeat(32)]);
            }
            "explicit" => {
                launch.args(["--tip-digest", &expected]);
            }
            _ => {}
        }
        let (next, _) = cluster.build_qc_chain(parent, vec![vec![]], all);
        let (child, live) = send(&peer, &rpc, &mut launch, &next[0]);
        drop(live);
        let out = child.wait_with_output().unwrap();
        match case {
            "bad-vote" | "missing-quorum" => fails(out, 4, "QcRejected"),
            "explicit-mismatch" | "zero" => fails(out, 4, "checkpoint digest"),
            _ => {
                let data = row(out);
                assert_eq!(data["first_parent_digest"], expected);
                assert_eq!(data["parent_from_qc"], case == "certified");
                assert_eq!(data["signed_snapshot"], false);
                assert_eq!(data["matched_checkpoint_root"], pinned);
                assert_eq!(data["checkpoint_round"], 52);
                assert_eq!(data["first_round"], 53);
            }
        }
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!dir.0.join("data").exists());
}

// INFERRED #115. A single gap page has two commit proofs followed by
// the retained live block. A correctly signed sibling is still a fork.
#[test]
fn native_batches_chain_across_proofs_in_one_gap_page_and_the_retained_live_row() {
    use node115_abci::state::state_scalars::Scalar;
    let (dir, mut state, cluster, ip) = setup("named-batches");
    let path = dir.0.join("trusted/state.rmp");
    state.locus.ctx.height = 13;
    state.locus.ctx.round = 52;
    fs::write(dir.0.join("trusted/lt_hashes.json"), sidecar().to_string()).unwrap();
    let all = &[0, 1, 2, 3, 4];
    let (_, qc) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![], vec![]], all);
    let (first, parent) = cluster.build_qc_chain(qc.clone(), vec![vec![], vec![]], all);
    let (_, sibling) = cluster.build_qc_chain(qc, vec![vec![], vec![vec![42]]], all);
    let (second, next) = cluster.build_qc_chain(parent, vec![vec![]], all);
    let (other, _) = cluster.build_qc_chain(sibling, vec![vec![]], all);
    let (live, _) = cluster.build_qc_chain(next, vec![vec![]], all);
    let peer = TcpListener::bind((ip, 4001)).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    for (case, limit, freeze, emitted, error) in [
        ("default", None, None, 1, ""),
        ("bounded", Some("2"), None, 2, ""),
        ("full", Some("3"), None, 3, ""),
        ("sibling", Some("3"), None, 1, "checkpoint digest"),
        ("invalid", Some("3"), None, 1, "NV admission"),
        ("cross", Some("3"), Some(14), 0, "exceeds scheduled freeze"),
        (
            "freeze",
            Some("3"),
            Some(16),
            2,
            "frozen before batch limit",
        ),
    ] {
        state.scalars[1] = Some(freeze.map_or(Scalar::None, Scalar::U64));
        let bytes = state.encode().unwrap();
        fs::write(&path, &bytes).unwrap();
        let pin = inspect_root(&dir, ChainName::Mainnet);
        let mut launch = cmd(&dir);
        launch.args(["--checkpoint-root", &pin]);
        if let Some(n) = limit {
            launch.args(["--verify-batches", n]);
        }
        let (child, socket) = send(&peer, &rpc, &mut launch, &live[0]);
        let mut gap = accept(&rpc);
        assert_eq!(read_frame(&mut gap), frame(&[0, 53, 55]));
        let mut last = second[0].clone();
        match case {
            "sibling" => last = other[0].clone(),
            "invalid" => last.block.signature.limbs[0] ^= 1,
            _ => {}
        }
        let page = encode_client_blocks_reply(&[&first[0], &first[1], &last]).unwrap();
        gap.write_all(&frame(&page)).unwrap();
        drop((gap, socket));
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let rows: Vec<Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        println!(
            "native {case} emitted={} exit={} expected={error}",
            rows.len(),
            out.status
        );
        assert_eq!(
            out.status.code(),
            Some(if error.is_empty() { 0 } else { 4 }),
            "{case} {err}"
        );
        assert!(err.contains(error), "{case} {err}");
        assert_eq!(rows.len(), emitted, "{case} {err}");
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["kind"], "verified_batch");
            assert_eq!(row["checkpoint_height"], 13);
            assert_eq!(row["checkpoint_round"], 52);
            assert_eq!(row["matched_checkpoint_root"], pin);
            assert_eq!(row["verified_height"], 15 + i);
            assert_eq!(row["last_round"], 54 + i);
            assert_eq!(row["blocks"], if i == 0 { 2 } else { 1 });
            assert_eq!(row["parent_from_qc"], i == 0);
            assert_eq!(row["batch_verified"], true);
            assert_eq!(row["executed"], false);
            assert_eq!(row["network_root_verified"], false);
            assert_eq!(row["frozen"], case == "freeze" && i == 1);
            if i != 0 {
                assert_eq!(row["first_parent_digest"], rows[i - 1]["last_block_digest"]);
            }
        }
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(!dir.0.join("data").exists());
    }
}

// A timeout skips rounds without skipping heights. The first proof's
// delivery must not move execution past its original readiness threshold.
#[test]
fn native_batches_do_not_advance_execution_history_on_timeout() {
    use node115_client_block_success::{Parent, TimeoutCertificate};
    let (dir, mut state, cluster, ip) = setup("named-wait");
    state.locus.ctx.height = 13;
    state.locus.ctx.round = 52;
    let path = dir.0.join("trusted/state.rmp");
    let bytes = state.encode().unwrap();
    fs::write(&path, &bytes).unwrap();
    let all = &[0, 1, 2, 3, 4];
    let (_, qc) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![], vec![]], all);
    let digest = format_hex_32(&qc.hash);
    let certificate = TimeoutCertificate {
        field: 2050,
        quorum_certificate: qc,
        votes: all
            .iter()
            .map(|&i| cluster.validators[i].sign_timeout(cluster.pair, 2050, 52))
            .collect(),
    };
    let mut first = cluster.build_block(
        Parent::Timeout {
            certificate,
            quorum_certificate: None,
        },
        2051,
        50,
        vec![],
    );
    let parent = cluster.attach_commit_proof(&mut first, 2051, 52, 50, all);
    let peer = TcpListener::bind((ip, 4001)).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    for (stake, committed, expected, error) in [
        (2049, 2049, 3, ""),
        (2049, 2050, 1, "stake history is not ready"),
        (2050, 2049, 2, "needs newer checkpoint history"),
    ] {
        let mut next =
            cluster.build_block(Parent::QuorumCertificate(parent.clone()), 2052, 50, vec![]);
        cluster.attach_commit_proof(&mut next, 2052, 2051, committed, all);
        let qc = cluster.make_qc(
            2052,
            2051,
            stake,
            client_block_digest(&next.block.header),
            all,
        );
        let (third, _) = cluster.build_qc_chain(qc, vec![vec![]], all);
        let (child, mut socket) = send(
            &peer,
            &rpc,
            cmd(&dir).args(["--tip-digest", &digest, "--verify-batches", "3"]),
            &first,
        );
        socket
            .write_all(&frame(
                &encode_replay_block(&next.block, Some(&next.attachments)).unwrap(),
            ))
            .unwrap();
        if expected > 1 {
            socket
                .write_all(&frame(
                    &encode_replay_block(&third[0].block, Some(&third[0].attachments)).unwrap(),
                ))
                .unwrap();
        }
        drop(socket);
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        let rows: Vec<Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        println!(
            "native wait stake={stake} committed={committed} emitted={} {}",
            rows.len(),
            out.status
        );
        assert_eq!(rows.len(), expected, "{err}");
        assert_eq!(rows[0]["verified_height"], 14);
        assert_eq!(rows[0]["last_round"], 2051);
        if error.is_empty() {
            assert!(out.status.success(), "{err}");
            assert_eq!(rows[1]["verified_height"], 15);
            assert_eq!(rows[2]["verified_height"], 16);
        } else {
            assert_eq!(out.status.code(), Some(4));
            assert!(err.contains(error), "{err}");
        }
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn startup_directory_does_not_trust_a_receipt_or_silently_fall_back_to_file_mode() {
    use bincode_fork::{encode_to_vec, standard};
    use net_utils::GreetingHash;
    use node115_abci::abci_hash::compute_linked_l1_digest;

    let (dir, state, _, _) = setup("native-bundle");
    let trusted = dir.0.join("trusted");
    let bytes = state.encode().unwrap();
    fs::write(trusted.join("state.rmp"), &bytes).unwrap();
    fs::write(trusted.join("lt_hashes.json"), sidecar().to_string()).unwrap();
    let root = inspect_root(&dir, ChainName::Mainnet);
    let last = hl_node::engine::parse_hex_32(&root).unwrap();
    let first = compute_linked_l1_digest(&bytes, &last);
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args([
                "--chain",
                "Mainnet",
                "run-non-validator",
                "--verify-gossip",
                "trusted",
                "--checkpoint-root",
                &root,
                "--dry-run",
            ])
            .output()
            .unwrap()
    };
    let fake = json!({"kind":"startup_checkpoint","chain":"Mainnet","height":11,
        "abci_digest":root,"l1_hash":format_hex_32(&first),"verified":true});
    fs::write(trusted.join("receipt.json"), fake.to_string()).unwrap();
    let path = trusted.join("greeting_hash.bin");
    fails(check(), 4, "admission failed");
    let mut proof = encode_to_vec(
        GreetingHash::Signatures {
            first,
            last,
            left: vec![],
            right: vec![],
        },
        standard(),
    )
    .unwrap();
    fs::write(&path, &proof).unwrap();
    fails(check(), 4, "L1 hash no quorum");
    proof.push(0);
    fs::write(&path, &proof).unwrap();
    fails(check(), 4, "trailing bytes");
    let maps = encode_to_vec(
        GreetingHash::Maps {
            first,
            last,
            left: vec![],
            right: vec![],
        },
        standard(),
    )
    .unwrap();
    fs::write(&path, &maps).unwrap();
    fails(check(), 4, "map quorum requires signed");
    assert_eq!(fs::read(&path).unwrap(), maps);
    assert_eq!(fs::read(trusted.join("state.rmp")).unwrap(), bytes);
    assert!(!dir.0.join("data").exists());
}

// Synthetic admission isolates the handoff after the two signer gates.
// The process test above separately proves production rejects empty lists.
#[test]
fn admitted_bytes_anchor_the_first_timeout_without_rereading_the_snapshot() {
    use bincode_fork::ByteVec;
    use hl_node::loopback_sync::ingress::NamedVerifier;
    use net_utils::{AbciStreamGreeting, GreetingHash};
    use node_runtime::{
        EvmCheckpointHome, StateQuorum,
        peer_sync::{NvInput, NvStream},
    };
    use node115_abci::abci_hash::compute_linked_l1_digest;
    use node115_client_block_success::{Parent, ReplayPayload, TimeoutCertificate};

    let (dir, mut state, cluster, _) = setup("admitted-timeout");
    let trusted = dir.0.join("trusted");
    state.locus.ctx.height = 13;
    state.locus.ctx.round = 52;
    let bytes = state.encode().unwrap();
    let cache = trusted.join("lt_hashes.json");
    let path = trusted.join("state.rmp");
    fs::write(&path, &bytes).unwrap();
    fs::write(&cache, sidecar().to_string()).unwrap();
    let chain = ChainName::Mainnet;
    let last = hl_node::engine::parse_hex_32(&inspect_root(&dir, chain)).unwrap();
    let first = compute_linked_l1_digest(&bytes, &last);
    let admitted = || {
        EvmCheckpointHome::admit_state_reply(
            AbciStreamGreeting::Kind0 {
                blob: ByteVec(bytes.clone()),
                height: 13,
                hash: Box::new(GreetingHash::Signatures {
                    first,
                    last,
                    left: vec![],
                    right: vec![],
                }),
            },
            |vote, evidence| {
                vote.height == 13
                    && vote.l1_hash == first
                    && matches!(evidence, StateQuorum::Left([]) | StateQuorum::Right([]))
            },
        )
        .unwrap()
    };
    let checked = admitted();
    fs::write(&path, ALT).unwrap();
    let open = |snapshot, root| NamedVerifier::from_admitted(chain, &trusted, snapshot, None, root);
    let mut verifier = open(checked, None).unwrap();
    assert_eq!(verifier.tip(), (52, [109, 50]));
    assert_eq!(verifier.matched_root(), Some(last));
    assert!(verifier.signed_snapshot() && verifier.uses_parent_certificate());
    assert!(open(admitted(), Some(last)).is_ok());
    assert!(
        open(admitted(), Some([0; 32]))
            .err()
            .unwrap()
            .to_string()
            .contains("disagrees")
    );
    let mut shifted = admitted();
    shifted.height += 1;
    assert!(
        open(shifted, None)
            .err()
            .unwrap()
            .to_string()
            .contains("height mismatch")
    );
    let mut swapped = sidecar();
    swapped["accounts_hash"]["n_elements"] = json!(777);
    let paired =
        hl_node::checkpoint_root::evm_db_lt_hashes::read_lt_hashes_sidecar(&trusted).unwrap();
    fs::write(cache, swapped.to_string()).unwrap();
    assert_eq!(verifier.matched_evm_hashes(), Some(&paired));
    assert!(
        open(admitted(), None)
            .err()
            .unwrap()
            .to_string()
            .contains("checkpoint root mismatch")
    );

    let all = &[0, 1, 2, 3, 4];
    let (_, qc) = cluster.build_qc_chain(cluster.genesis_qc(), vec![vec![], vec![]], all);
    for damaged in [true, false] {
        let mut certificate = TimeoutCertificate {
            field: 53,
            quorum_certificate: qc.clone(),
            votes: all
                .iter()
                .map(|&i| cluster.validators[i].sign_timeout(cluster.pair, 53, 52))
                .collect(),
        };
        if damaged {
            certificate.quorum_certificate.votes.truncate(1);
        }
        let mut next = cluster.build_block(
            Parent::Timeout {
                certificate,
                quorum_certificate: None,
            },
            54,
            50,
            vec![],
        );
        cluster.attach_commit_proof(&mut next, 54, 52, 50, all);
        let (tip, pair) = verifier.tip();
        let mut stream = NvStream::new(tip);
        let mut session = stream.start_session(pair);
        let payload = ReplayPayload::Block {
            block: Box::new(next.block),
            attachments: Some(next.attachments),
        };
        let NvInput::Block(replay) = session.accept(payload, |_| panic!()).unwrap() else {
            panic!()
        };
        let result = verifier.step(replay, |_, _, _| panic!("unexpected gap"));
        if damaged {
            let reason = result.err().unwrap().to_string();
            assert!(reason.contains("QcRejected"), "{reason}");
        } else {
            let batch = result.unwrap().1.unwrap();
            assert_eq!(batch.first_parent_digest, qc.hash);
            assert_eq!(
                (batch.checkpoint_height, batch.first_round, batch.count),
                (13, 54, 1)
            );
        }
    }
}
