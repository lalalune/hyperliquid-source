#![cfg(unix)]
//! INFERRED #115 RE-012-peer-ingress. Process checks with the local #115
//! cluster and reconstructed peer messages. Never dial a public address.
mod node_processes;

use global_constants::ChainName;
use hl_node::{client_block_sync::encode_client_blocks_reply, engine::NodeEngine};
use net_utils::gossip::BroadcastGroup;
use node_processes::{Dir, cluster, frame, genesis, greeting, read_frame};
use node_runtime::gossip_rpc::wire::ReplayPayload;
use node115_client_block_success::{Client, Parent};
use node115_replay_wire_encoder::{encode_replay_block, encode_replay_payload};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

fn configure(dir: &Dir, ip: Ipv4Addr, split: bool) {
    let cfg = json!({"chain":"Testnet","root_node_ips":[{"Ip":ip}],
        "split_client_blocks":split,"try_new_peers":true});
    fs::write(dir.0.join("override_gossip_config.json"), cfg.to_string()).unwrap();
}

fn node(dir: &Dir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    cmd.current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args(["--chain", "Testnet", "run-non-validator"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn sync(dir: &Dir, count: &str) -> Command {
    let mut cmd = node(dir);
    cmd.args(["--sync-gossip", count, "--data-dir", "data"]);
    cmd
}

fn failure(out: Output, code: i32) -> String {
    let log = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(code), "{log}");
    assert!(out.stdout.is_empty(), "{log}");
    log
}

fn rows(out: Output) -> Vec<Value> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            println!("{line}");
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["kind"], "checkpoint");
            assert_eq!(row["batch_verified"], true);
            assert_eq!(row["network_root_verified"], false);
            assert_eq!(row["requested_chain"], "Testnet");
            row
        })
        .collect()
}

fn checkpoint(dir: &Dir) -> (u64, u64, String) {
    let e = NodeEngine::inspect(ChainName::Testnet, &dir.0.join("data")).unwrap();
    (e.latest_height(), e.latest_round(), e.abci_state_root_hex())
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + Duration::from_secs(25);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                return stream;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) => panic!("expected a peer connection: {e}"),
        }
    }
}

#[test]
fn sync_requires_a_trusted_checkpoint_and_explicit_exclusive_mode() {
    let dir = Dir::new("sync-empty");
    configure(&dir, Ipv4Addr::LOCALHOST, false);
    for args in [
        vec!["--sync-gossip", "1"],
        vec!["--sync-gossip", "0", "--data-dir", "data"],
        vec!["--sync-gossip", "watch", "--data-dir", "data"],
        vec![
            "--sync-gossip",
            "1",
            "--data-dir",
            "data",
            "--observe-gossip",
            "1",
        ],
        vec!["--sync-gossip", "1", "--data-dir", "data", "--serve-info"],
        vec![
            "--sync-gossip",
            "1",
            "--data-dir",
            "data",
            "--sync-gossip",
            "2",
        ],
    ] {
        failure(node(&dir).args(args).output().unwrap(), 2);
    }
    for args in [vec![], vec!["--dry-run"]] {
        let err = failure(sync(&dir, "1").args(args).output().unwrap(), 4);
        assert!(err.contains("trusted existing checkpoint"), "{err}");
        assert!(!dir.0.join("data").exists());
    }
    dir.open().persist_checkpoint().unwrap();
    let err = failure(sync(&dir, "1").output().unwrap(), 4);
    assert!(err.contains("validator or stake history"), "{err}");
    let dir = genesis("sync-readonly", &cluster());
    configure(&dir, Ipv4Addr::LOCALHOST, false);
    // RocksDB is already locked. An inspection can still succeed.
    let mut engine = dir.open();
    let ok = sync(&dir, "follow").arg("--dry-run").output().unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let lock = fs::File::create(dir.0.join("data/hl-node.lock")).unwrap();
    lock.try_lock().unwrap();
    let err = failure(sync(&dir, "1").output().unwrap(), 4);
    assert!(err.contains("in use by another hl-node"), "{err}");
    assert!(
        sync(&dir, "1")
            .arg("--dry-run")
            .output()
            .unwrap()
            .status
            .success()
    );
    drop(lock);
    engine.set_hardfork_height(Some(0));
    engine.persist_checkpoint().unwrap();
    let err = failure(sync(&dir, "1").arg("--dry-run").output().unwrap(), 4);
    assert!(err.contains("frozen"), "{err}");
}

fn block(c: &Client) -> Vec<u8> {
    frame(&encode_replay_block(&c.block, Some(&c.attachments)).unwrap())
}

fn start(dir: &Dir, count: &str, peer: &TcpListener, split: bool) -> (Child, TcpStream) {
    let child = sync(dir, count).spawn().unwrap();
    let mut live = accept(peer);
    let group = if split {
        BroadcastGroup::SplitClientBlocks
    } else {
        BroadcastGroup::Default
    };
    assert_eq!(read_frame(&mut live), frame(&greeting(false, group)));
    live.write_all(&frame(&[3])).unwrap();
    (child, live)
}

#[test]
fn recover_a_missing_parent_verify_split_payloads_and_restart_at_the_saved_digest() {
    let cluster = cluster();
    let source = genesis("sync-seed", &cluster);
    let dir = genesis("sync-reader", &cluster);
    #[cfg(target_os = "linux")]
    let ip = node_processes::ip(10);
    #[cfg(not(target_os = "linux"))]
    let ip = Ipv4Addr::LOCALHOST;
    let peer = TcpListener::bind((ip, 4001)).unwrap();
    let rpc = TcpListener::bind((ip, 4002)).unwrap();
    configure(&dir, ip, false);
    let base = checkpoint(&dir);
    let (expected, clients, last) = node_processes::extend(
        &source,
        &cluster,
        cluster.genesis_qc(),
        vec![vec![b"one".to_vec()], vec![b"two".to_vec()]],
    );
    let mut altered = clients[1].clone();
    altered.attachments[0].bytes.push(9);
    let mut bad_sig = clients[1].clone();
    bad_sig.block.signature.limbs[0] ^= 1;
    let mut bad_proof = clients[1].clone();
    bad_proof
        .block
        .commit_proof
        .as_mut()
        .unwrap()
        .quorum_certificate
        .votes
        .clear();
    for invalid in [altered, bad_sig, bad_proof] {
        let (child, mut live) = start(&dir, "1", &peer, false);
        live.write_all(&block(&clients[0])).unwrap();
        live.write_all(&block(&invalid)).unwrap();
        drop(live);
        let err = failure(child.wait_with_output().unwrap(), 4);
        assert!(err.contains("NV admission"), "{err}");
        assert_eq!(checkpoint(&dir), base);
    }
    // A fork mismatch is terminal even before bootstrap. A stream ending
    // before the first commit proof must not persist an unconfirmed row.
    let mut foreign = clients[0].clone();
    let Parent::QuorumCertificate(qc) = &mut foreign.block.header.parent else {
        unreachable!()
    };
    qc.fields[0] = 1634;
    for (row, fork) in [(&foreign, true), (&clients[0], false)] {
        let (child, mut live) = start(&dir, "1", &peer, false);
        live.write_all(&block(row)).unwrap();
        drop(live);
        let err = failure(child.wait_with_output().unwrap(), 4);
        assert_eq!(err.contains("Hardfork"), fork, "{err}");
        assert_eq!(checkpoint(&dir), base);
    }
    // The second block's parent triggers exactly 1..=1 on the same root.
    for (index, reply) in [
        encode_client_blocks_reply(&[&clients[1]]).unwrap(),
        encode_client_blocks_reply(&[]).unwrap(),
        encode_client_blocks_reply(&[&foreign]).unwrap(),
        encode_client_blocks_reply(&[&clients[0]]).unwrap(),
    ]
    .into_iter()
    .enumerate()
    {
        let (child, mut live) = start(&dir, "1", &peer, false);
        live.write_all(&block(&clients[1])).unwrap();
        let mut query = accept(&rpc);
        assert_eq!(read_frame(&mut query), frame(&[0, 1, 1]));
        query.write_all(&frame(&reply)).unwrap();
        drop((query, live));
        let out = child.wait_with_output().unwrap();
        if index < 3 {
            let err = failure(out, 4);
            if index == 2 {
                assert!(err.contains("bootstrap hardfork mismatch"), "{err}");
            }
            assert_eq!(checkpoint(&dir), base);
        } else {
            let data = rows(out);
            assert_eq!(data.len(), 1);
            assert_eq!(data[0]["height"], 2);
            assert_eq!(data[0]["local_abci_root"], expected);
        }
    }
    let saved = checkpoint(&dir);
    assert_eq!(saved, (2, 2, expected));
    // Valid certificates for a different history cannot replace our tip.
    let (_, other_tip) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"other".to_vec()], vec![]],
        &[0, 1, 2],
    );
    let (other, _) = cluster.build_qc_chain(other_tip, vec![vec![]], &[0, 1, 2]);
    let (child, mut live) = start(&dir, "1", &peer, false);
    live.write_all(&block(&other[0])).unwrap();
    let err = failure(child.wait_with_output().unwrap(), 4);
    assert!(err.contains("checkpoint digest"), "{err}");
    assert_eq!(checkpoint(&dir), saved);

    configure(&dir, ip, true);
    let (_, third, next) =
        node_processes::extend(&source, &cluster, last, vec![vec![b"three".to_vec()]]);
    let (expected, fourth, _) = node_processes::extend(&source, &cluster, next, vec![vec![]]);
    let (child, mut live) = start(&dir, "2", &peer, true);
    // A retained old block and a bare row without its transaction do not count.
    live.write_all(&block(&clients[1])).unwrap();
    let bare = frame(&encode_replay_block(&third[0].block, None).unwrap());
    live.write_all(&bare).unwrap();
    live.write_all(&frame(
        &encode_replay_payload(&ReplayPayload::Tx(b"three".to_vec())).unwrap(),
    ))
    .unwrap();
    live.write_all(&bare).unwrap();
    live.write_all(&block(&fourth[0])).unwrap();
    let rows = rows(child.wait_with_output().unwrap());
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["height"], 3);
    assert_eq!(rows[1]["height"], 4);
    assert_eq!(checkpoint(&dir), (4, 4, expected));
}

// No scripted protocol messages on either side. The reconstructed listener
// admits the peer through both callbacks and serves the missing parent only
// to a registered peer. Deliver round 2 alone to force that RPC.
#[cfg(target_os = "linux")]
#[test]
fn admitted_receiver_recovers_round_one_from_the_same_reconstructed_peer() {
    use node_processes::ip;
    use std::sync::{Arc, RwLock};
    let cluster = cluster();
    let source = genesis("sync-server", &cluster);
    let engine = Arc::new(RwLock::new(source.open()));
    let relay = hl_node::loopback_sync::serve(Ipv4Addr::LOCALHOST, &engine).unwrap();
    let dir = genesis("sync-client", &cluster);
    configure(&dir, Ipv4Addr::LOCALHOST, false);
    let mut child = sync(&dir, "1")
        .args(["--gossip-bind", &ip(7).to_string()])
        .spawn()
        .unwrap();
    let mut log = std::io::BufReader::new(child.stderr.take().unwrap());
    let mut trace = String::new();
    while !trace.contains("live greeting accepted") {
        assert_ne!(
            std::io::BufRead::read_line(&mut log, &mut trace).unwrap(),
            0,
            "{trace}"
        );
    }
    assert!(trace.contains("answered Peers callback on 4002"), "{trace}");
    let (clients, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"parent".to_vec()], vec![b"child".to_vec()]],
        &[0, 1, 2],
    );
    let expected = {
        let mut e = engine.write().unwrap();
        e.apply_verified_clients(clients.clone(), &cluster.execution())
            .unwrap();
        e.abci_state_root_hex()
    };
    relay.block(&clients[1]).unwrap();
    let result = child.wait_with_output().unwrap();
    std::io::Read::read_to_string(&mut log, &mut trace).unwrap();
    println!("{trace}");
    assert!(result.status.success(), "{trace}");
    let observed = rows(result);
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0]["height"], 2);
    assert_eq!(observed[0]["local_abci_root"], expected);
    assert_eq!(checkpoint(&dir), (2, 2, expected));
}

// Follow drops the unconfirmed branch on EOF. The next peer sends a
// different round 1 with a valid proof, which must be accepted from genesis.
#[cfg(target_os = "linux")]
#[test]
fn follow_discards_pending_blocks_on_reconnect_and_advances_from_the_durable_tip() {
    use std::io::{BufRead, BufReader};
    let c = cluster();
    let dir = genesis("sync-reconnect", &c);
    let ip = node_processes::ip(12);
    configure(&dir, ip, false);
    let peer = TcpListener::bind((ip, 4001)).unwrap();
    let (mut child, mut live) = start(&dir, "follow", &peer, false);
    let lines = BufReader::new(child.stdout.take().unwrap());
    struct Follower(Child);
    impl Drop for Follower {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _guard = Follower(child);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for row in lines.lines() {
            if tx.send(row).is_err() {
                break;
            }
        }
    });
    let (pending, _) = c.build_qc_chain(
        c.genesis_qc(),
        vec![vec![b"orphan".to_vec()], vec![]],
        &[0, 1, 2],
    );
    live.write_all(&block(&pending[0])).unwrap();
    drop(live);
    let source = genesis("sync-reconnect-source", &c);
    let mut qc = c.genesis_qc();
    for height in [1u64, 2] {
        let mut live = accept(&peer);
        assert_eq!(
            read_frame(&mut live),
            frame(&greeting(false, BroadcastGroup::Default))
        );
        assert_eq!(checkpoint(&dir).0, height - 1);
        let (expected, blocks, next) =
            node_processes::extend(&source, &c, qc, vec![vec![vec![height as u8]]]);
        qc = next;
        live.write_all(&frame(&[3])).unwrap();
        live.write_all(&block(&blocks[0])).unwrap();
        let line = rx.recv_timeout(Duration::from_secs(15)).unwrap().unwrap();
        let row: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(row["height"], height);
        assert_eq!(row["local_abci_root"], expected);
        assert_eq!(checkpoint(&dir), (height, height, expected));
    }
}
