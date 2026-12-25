#![cfg(unix)]
//! INFERRED #115 RE-012-peer-ingress. Only the signed metadata is captured.
//! The validators, checkpoint and traffic are synthetic and stay on loopback.
mod node_processes;

use global_constants::ChainName;
use hl_node::engine::NodeEngine;
use net_utils::gossip::BroadcastGroup;
use node_processes::{Dir, frame, greeting, qc_cluster::TestCluster, read_frame};
use node_runtime::{Chain, artifact::IndexedNodeMetadata};
use node115_replay_wire_encoder::encode_replay_block;
use node115_staking::{
    delegation::ActiveValidatorStake,
    jailing::JailingTime,
    snapshot::{history::HistoryRows, membership::StakeRow},
    validator_lifecycle::{RegisteredValidator, ValidatorProfileInput},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    net::TcpListener,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const DOC: &[u8] = include_bytes!("../../../artifacts/node/115/node_metadata.json");

#[test]
fn ordered_release_payload_requires_both_signer_sets_and_the_correct_chain_and_index() {
    let primitives = node115_consensus::verification_primitives();
    let verify = |bytes: &[u8], chain, index| {
        IndexedNodeMetadata::from_signed_json(bytes, chain, index, &primitives.curve)
    };
    let doc = verify(DOC, Chain::Mainnet, 115).unwrap();
    assert_eq!(doc, IndexedNodeMetadata::from_reader(DOC).unwrap());
    assert_eq!((doc.index, doc.metadata.hv), (115, 109));
    assert!(verify(DOC, Chain::Mainnet, 109).is_err());
    assert!(verify(DOC, Chain::Testnet, 115).is_err());
    assert!(verify(DOC, Chain::Local, 115).is_err());
    let original = std::str::from_utf8(DOC).unwrap();
    for key in ["a", "b"] {
        let list = original
            .split_once(&format!("\"{key}\": ["))
            .unwrap()
            .1
            .split_once(']')
            .unwrap()
            .0;
        let changed = original.replacen(list, "", 1);
        let err = verify(changed.as_bytes(), Chain::Mainnet, 115)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!("invalid signatures ({key})")),
            "{err}"
        );
    }
    for changed in [
        original.replace("\"hv\": 109", "\"hv\": 119"),
        original.replace("81ce5bc5", "81ce5bc6"),
        format!("{original}{}", " ".repeat(65536)),
    ] {
        assert!(verify(changed.as_bytes(), Chain::Mainnet, 115).is_err());
    }
}

fn sync(dir: &Dir, chain: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    cmd.current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            chain,
            "run-non-validator",
            "--sync-gossip",
            "1",
            "--data-dir",
            "data",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn dry(dir: &Dir, chain: &str, expected: Option<&str>) {
    let out = sync(dir, chain).arg("--dry-run").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.stdout.is_empty());
    if let Some(msg) = expected {
        assert_eq!(out.status.code(), Some(4), "{err}");
        assert!(err.contains(msg), "{err}");
    } else {
        assert!(out.status.success(), "{err}");
    }
}

#[test]
fn public_roots_require_local_signed_metadata_even_when_a_loopback_root_is_first() {
    let dir = node_processes::genesis("sync-mixed", &node_processes::cluster());
    let cfg = json!({"chain":"Testnet","try_new_peers":false,"split_client_blocks":false,"root_node_ips":[{"Ip":"127.0.0.1"},{"Ip":"192.0.2.20"}]});
    fs::write(dir.0.join("override_gossip_config.json"), cfg.to_string()).unwrap();
    dry(&dir, "Testnet", Some("node_metadata.json"));
    fs::write(dir.0.join("data/node_metadata.json"), DOC).unwrap();
    dry(&dir, "Testnet", Some("invalid signatures"));
}

// These keys are used to project the stake map at 0x4224b4e. Map them to
// local test signers in this fixture only. No public validator keys are held.
fn fixture(dir: &Dir, cluster: &TestCluster) -> std::path::PathBuf {
    let mut owners = Vec::new();
    node_runtime::home_node::validator_node_ips(Chain::Mainnet, |owner| {
        owners.push(*owner);
        None
    });
    owners.push([
        0x66, 0xbe, 0x52, 0xec, 0x79, 0xf8, 0x29, 0xcc, 0x88, 0xe5, 0x77, 0x8a, 0x25, 0x5e, 0x2c,
        0xb9, 0x49, 0x27, 0x98, 0xfd,
    ]);
    assert_eq!(owners.len(), cluster.validators.len());
    let mut engine = NodeEngine::open_or_restore(ChainName::Mainnet, &dir.0.join("data")).unwrap();
    // Build the fixture through actual fork transitions. Changing only
    // abci_state_meta.json cannot select a fork in the restored engine.
    for _ in 1..cluster.pair[0] {
        engine.set_hardfork_height(Some(0));
        hl_node::hardfork::begin_after_freeze(&mut engine);
    }
    assert_eq!(engine.hardfork_version(), cluster.pair[0]);
    let at = JailingTime::new(739_000, 0, 0);
    let mut validators = engine.validators_mut();
    for (&owner, v) in owners.iter().zip(&cluster.validators) {
        let profile = ValidatorProfileInput {
            node_ip: [192, 0, 2, 1],
            name: "fixture".into(),
            description: String::new(),
            commission_bps: 0,
            disable_delegations: false,
            signer: v.address,
        };
        validators.validators.insert(
            owner,
            RegisteredValidator {
                profile,
                registered_at: at,
                last_signer_or_ip_change: at,
                total_delegated: 0,
            },
        );
    }
    drop(validators);
    let stake = ActiveValidatorStake {
        epoch_min_stake: 7,
        current_stake: 9,
    };
    let row = StakeRow {
        limit: None,
        active: owners.iter().map(|&k| (k, stake)).collect(),
    };
    let anchor = cluster.pair[1];
    engine.initialize_hardfork_round(anchor).unwrap();
    let mut epochs = engine.epochs_mut();
    (epochs.period, epochs.n_keep) = (1000, 30);
    epochs.history.anchor = anchor;
    epochs.history.rows = HistoryRows::Ring([(anchor, row)].into());
    drop(epochs);
    engine.l1_validators_mut().members = owners.into_iter().collect();
    engine
        .persist_checkpoint()
        .unwrap()
        .join("abci_state_meta.json")
}

#[test]
fn signed_release_cannot_upgrade_a_genesis_checkpoint() {
    let dir = Dir::new("sync-mainnet-wrong-fork");
    let data = dir.0.join("data");
    let engine = NodeEngine::open_or_restore(ChainName::Mainnet, &data).unwrap();
    let path = engine.persist_checkpoint().unwrap();
    let before = engine.abci_state_root();
    drop(engine);
    let cfg = json!({"chain":"Mainnet","try_new_peers":false,"split_client_blocks":false,"root_node_ips":[{"Ip":"127.0.0.1"}]});
    fs::write(dir.0.join("override_gossip_config.json"), cfg.to_string()).unwrap();
    fs::write(data.join("node_metadata.json"), DOC).unwrap();
    dry(&dir, "Mainnet", Some("hardfork mismatch"));
    let restored = NodeEngine::inspect(ChainName::Mainnet, &data).unwrap();
    assert_eq!(restored.abci_state_root(), before);
    assert_eq!(restored.hardfork_version(), 1);
    assert!(path.join("CHECKPOINT_COMPLETE").is_file());
}

#[test]
fn signed_startup_preserves_fork_109_through_replay_persistence_and_restart() {
    let dir = Dir::new("sync-mainnet-fixture");
    let mut cluster = TestCluster::with_stakes(
        &[(11, 200), (22, 200), (33, 200), (44, 200), (55, 200)],
        [109, 50],
        0.6,
    );
    cluster.extra_members = cluster.validators.iter().map(|v| v.address).collect();
    let path = fixture(&dir, &cluster);
    #[cfg(target_os = "linux")]
    let ip = node_processes::ip(11);
    #[cfg(not(target_os = "linux"))]
    let ip = std::net::Ipv4Addr::LOCALHOST;
    let cfg = json!({"chain":"Mainnet","try_new_peers":false,"split_client_blocks":false,"root_node_ips":[{"Ip":ip}]});
    fs::write(dir.0.join("override_gossip_config.json"), cfg.to_string()).unwrap();
    fs::write(dir.0.join("data/node_metadata.json"), DOC).unwrap();
    let mut meta: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(meta["hardfork_version"], 109);
    meta["hardfork_version"] = json!(1);
    fs::write(&path, meta.to_string()).unwrap();
    dry(&dir, "Mainnet", Some("differs from"));
    assert!(NodeEngine::inspect(ChainName::Mainnet, &dir.0.join("data")).is_err());
    meta["hardfork_version"] = json!(109);
    meta["round"] = json!(1);
    fs::write(&path, meta.to_string()).unwrap();
    dry(&dir, "Mainnet", Some("position mismatch"));
    meta["round"] = json!(cluster.pair[1]);
    fs::write(&path, meta.to_string()).unwrap();
    let restored = NodeEngine::inspect(ChainName::Mainnet, &dir.0.join("data")).unwrap();
    assert_eq!(restored.hardfork_pair(), cluster.pair);
    dry(&dir, "Mainnet", None);

    // Simulate interruption between the two publication renames. Dry
    // inspection must check the selected record without recovering it.
    let live = path.parent().unwrap();
    let pending = live.with_file_name(".replaced-0");
    fs::rename(live, &pending).unwrap();
    dry(&dir, "Mainnet", None);
    assert!(!live.exists() && pending.is_dir());
    meta["height"] = json!(1);
    fs::write(pending.join("abci_state_meta.json"), meta.to_string()).unwrap();
    dry(&dir, "Mainnet", Some("position mismatch"));
    meta["height"] = json!(0);
    fs::write(pending.join("abci_state_meta.json"), meta.to_string()).unwrap();
    fs::rename(pending, live).unwrap();

    let listener = TcpListener::bind((ip, 4001)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let status = TcpListener::bind((ip, 4002)).unwrap();
    status.set_nonblocking(true).unwrap();
    let answer = |height, version| {
        let end = Instant::now() + Duration::from_secs(20);
        let mut request = loop {
            match status.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("expected status: {e}"),
            }
        };
        request.set_nonblocking(false).unwrap();
        request
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(read_frame(&mut request), frame(&[2]));
        let reply = net_utils::GossipRpcResponse::GossipStatus(Some(net_utils::GossipStatus {
            latest_height: height,
            hardfork_height: 0,
            hardfork: net_utils::Hardfork { version, round: 50 },
            latest_consensus_round: None,
        }));
        request
            .write_all(&frame(
                &bincode_fork::encode_to_vec(reply, bincode_fork::standard()).unwrap(),
            ))
            .unwrap();
    };
    for (height, version, reason) in [(20_000, 109, "too far behind"), (1, 110, "stale hardfork")] {
        let child = sync(&dir, "Mainnet").spawn().unwrap();
        answer(height, version);
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(4), "{err}");
        assert!(err.contains(reason), "{err}");
        assert!(out.stdout.is_empty());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(!dir.0.join("data/hl-node.lock").exists());
        assert_eq!(fs::read_to_string(&path).unwrap(), meta.to_string());
        println!(
            "status height={height} version={version} rejected before writer and stream: {reason}"
        );
    }
    let mut qc = cluster.genesis_qc();
    for height in [1u64, 2] {
        let (clients, next) = cluster.build_qc_chain(qc, vec![vec![]], &[0, 1, 2, 3, 4]);
        qc = next;
        let child = sync(&dir, "Mainnet").spawn().unwrap();
        answer(19_999 + height - 1, 109);
        let end = Instant::now() + Duration::from_secs(25);
        let mut peer = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(e) => panic!("expected greeting: {e}"),
            }
        };
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(
            read_frame(&mut peer),
            frame(&greeting(false, BroadcastGroup::Default))
        );
        peer.write_all(&frame(&[3])).unwrap();
        let c = &clients[0];
        peer.write_all(&frame(
            &encode_replay_block(&c.block, Some(&c.attachments)).unwrap(),
        ))
        .unwrap();
        drop(peer);
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let row: Value = serde_json::from_slice(&out.stdout).unwrap();
        println!("{row}");
        assert_eq!(row["hardfork"], json!([109, 50]));
        assert_eq!(row["height"], height);
        let round = cluster.pair[1] + height;
        assert_eq!(row["round"], round);
        assert_eq!(row["batch_verified"], true);
        assert_eq!(row["network_root_verified"], false);
        dry(&dir, "Mainnet", None);
        let checked = Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(["--chain", "Mainnet", "check-reachability", "data"])
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );
        let status = String::from_utf8(checked.stdout).unwrap();
        assert!(
            status.contains(&format!("height={height} round={round}")),
            "{status}"
        );
        assert!(
            status.contains(row["local_abci_root"].as_str().unwrap()),
            "{status}"
        );
    }
}
