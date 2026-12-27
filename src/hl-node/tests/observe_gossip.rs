#![cfg(unix)]
//! INFERRED #115 RE-012-peer-ingress. Process-level integration controls.
//! These bytes were checked by the #115 reader/writer harnesses in both packets.

use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

mod node_processes;
use node_processes::{Dir, frame, read_frame};

const LIVE: &str =
    include_str!("../../../research/work-items/RE-012-i11360-live-stream-dialer/wire.tsv");
const RPC: &str = include_str!(
    "../../../research/work-items/RE-012-i11360-client-records-between-processes/wire.tsv"
);

fn wire(name: &str, side: &str) -> Vec<u8> {
    let raw = LIVE
        .lines()
        .chain(RPC.lines())
        .find_map(|line| {
            let mut parts = line.split('\t');
            (parts.next()? == name && parts.nth(1)? == side).then(|| parts.next().unwrap())
        })
        .expect("fixture");
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}

fn node(dir: &Dir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    cmd.current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args(["--chain", "Local", "run-non-validator", "--observe-gossip"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn configure(dir: &Dir, ip: Ipv4Addr, split: bool) {
    let config = serde_json::json!({"chain":"Local","root_node_ips":[{"Ip":ip}],
        "split_client_blocks":split,"try_new_peers":true});
    fs::write(
        dir.0.join("override_gossip_config.json"),
        config.to_string(),
    )
    .unwrap();
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let end = Instant::now() + Duration::from_secs(12);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                return stream;
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(err) => panic!("observer did not connect: {err}"),
        }
    }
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
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["verified"], false);
            assert_eq!(row["requested_chain"], "Local");
            row
        })
        .collect()
}

#[test]
fn only_explicit_non_validator_observation_with_matching_config() {
    let dir = Dir::new("observe-config");
    let defaults = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            "Testnet",
            "run-non-validator",
            "--observe-gossip",
            "watch",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(defaults.status.success());
    assert!(String::from_utf8_lossy(&defaults.stderr).contains("roots=2"));
    assert_eq!(node(&dir).arg("1").output().unwrap().status.code(), Some(4));
    configure(&dir, Ipv4Addr::LOCALHOST, false);
    for args in [
        vec!["0"],
        vec!["-1"],
        vec!["1", "--serve-info"],
        vec!["status", "--gossip-bind", "127.0.0.1"],
        vec!["1", "--data-dir", "data"],
        vec!["1", "--loopback-peers", "127.0.0.1"],
        vec!["1", "--observe-gossip", "2"],
        vec!["1", "--gossip-bind", "0.0.0.0"],
        vec!["--dry-run"],
    ] {
        assert_eq!(
            node(&dir).args(&args).output().unwrap().status.code(),
            Some(2),
            "{args:?}"
        );
    }
    for args in [
        vec!["--chain", "Local", "run-validator", "--observe-gossip", "1"],
        vec![
            "--chain",
            "Local",
            "--key",
            "unused",
            "run-non-validator",
            "--observe-gossip",
            "1",
        ],
        vec![
            "--chain",
            "Local",
            "run-non-validator",
            "--gossip-bind",
            "127.0.0.1",
        ],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
    }
    let mismatch = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            "Mainnet",
            "run-non-validator",
            "--observe-gossip",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("expected Mainnet"));
    configure(&dir, Ipv4Addr::new(192, 0, 2, 1), false);
    assert_eq!(
        node(&dir).arg("status").output().unwrap().status.code(),
        Some(4)
    );
    assert!(!dir.0.join("data").exists());
}

#[test]
fn signed_release_checks_only_the_version_and_never_authenticates_the_status() {
    let dir = Dir::new("release-status");
    #[cfg(target_os = "linux")]
    let ip = node_processes::ip(18);
    #[cfg(not(target_os = "linux"))]
    let ip = Ipv4Addr::LOCALHOST;
    let listener = TcpListener::bind((ip, 4002)).unwrap();
    let config = serde_json::json!({"chain":"Mainnet","root_node_ips":[{"Ip":ip}],
        "split_client_blocks":false,"try_new_peers":false});
    fs::write(
        dir.0.join("override_gossip_config.json"),
        config.to_string(),
    )
    .unwrap();
    let doc = include_bytes!("../../../artifacts/node/115/node_metadata.json");
    fs::write(dir.0.join("node_metadata.json"), doc).unwrap();
    let command = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hl-node"));
        c.current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(["--chain", "Mainnet", "run-non-validator"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    };
    for (args, expected) in [
        (&["--gossip-release", "115"][..], 2),
        (
            &[
                "--sync-gossip",
                "1",
                "--data-dir",
                "engine",
                "--gossip-release",
                "115",
            ],
            2,
        ),
        (
            &["--observe-gossip", "follow", "--gossip-release", "115"],
            2,
        ),
        (
            &["--observe-gossip", "status", "--gossip-release", "active"],
            4,
        ),
        (
            &["--bootstrap-gossip", "fresh", "--gossip-release", "115"],
            0,
        ),
        (
            &["--bootstrap-gossip", "fresh", "--gossip-release", "116"],
            4,
        ),
    ] {
        let result = command().args(args).arg("--dry-run").output().unwrap();
        assert_eq!(result.status.code(), Some(expected), "{args:?} {result:?}");
    }
    assert!(!dir.0.join("fresh").exists());
    assert!(!dir.0.join("engine").exists());
    for version in [108, 109, 110] {
        let child = command()
            .args(["--observe-gossip", "status", "--gossip-release", "115"])
            .spawn()
            .unwrap();
        let mut peer = accept(&listener);
        assert_eq!(read_frame(&mut peer), wire("sync/status", "dialer"));
        peer.write_all(&frame(&[2, 1, 0, 3, version, 0, 1, 3]))
            .unwrap();
        drop(peer);
        let out = child.wait_with_output().unwrap();
        if version == 109 {
            assert!(out.status.success(), "{out:?}");
            let row: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(row["release_index"], 115);
            assert_eq!(row["release_hardfork"], 109);
            assert_eq!(row["verified"], false);
        } else {
            assert_eq!(out.status.code(), Some(4));
            assert!(out.stdout.is_empty());
            assert!(String::from_utf8_lossy(&out.stderr).contains("signed release mismatch"));
        }
    }
}

#[test]
fn status_rejects_empty_and_other_variants() {
    use std::io::{BufRead, BufReader};
    let dir = Dir::new("observe-status");
    #[cfg(target_os = "linux")]
    let ip = node_processes::ip(5);
    #[cfg(not(target_os = "linux"))]
    let ip = Ipv4Addr::LOCALHOST;
    configure(&dir, ip, false);
    // INFERRED #115 RE-012-peer-ingress. Make 4002 available only after
    // the first refusal. One successful connect gets exactly one request.
    let start = Instant::now();
    let mut child = node(&dir).arg("status").spawn().unwrap();
    let mut log = BufReader::new(child.stderr.take().unwrap());
    let mut trace = String::new();
    while !trace.contains("Status dial failed") {
        if log.read_line(&mut trace).unwrap() == 0 {
            let code = child.wait().unwrap();
            panic!("no status retry ({code}): {trace}");
        }
    }
    let listener = TcpListener::bind((ip, 4002)).unwrap();
    let mut peer = accept(&listener);
    assert_eq!(read_frame(&mut peer), wire("sync/status", "dialer"));
    println!("Status request after {:?}", start.elapsed());
    assert!(start.elapsed() >= Duration::from_millis(1900));
    drop(peer);
    let result = child.wait_with_output().unwrap();
    assert_eq!(result.status.code(), Some(4));
    assert!(result.stdout.is_empty());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    for (response, valid) in [
        (frame(&[2, 0]), false),
        (frame(&[1, 0]), false),
        (vec![0, 0, 0, 121, 0], false),
        (vec![0, 0, 0, 1, 2, 0], false),
        (wire("sync/status", "listener"), true),
    ] {
        let child = node(&dir).arg("status").spawn().unwrap();
        let mut peer = accept(&listener);
        assert_eq!(read_frame(&mut peer), wire("sync/status", "dialer"));
        peer.write_all(&response).unwrap();
        drop(peer);
        let out = child.wait_with_output().unwrap();
        if !valid {
            assert_eq!(out.status.code(), Some(4));
            assert!(out.stdout.is_empty());
        } else {
            let data = rows(out);
            assert_eq!(data.len(), 1);
            assert_eq!(data[0]["latest_height"], 3);
            assert_eq!(data[0]["latest_consensus_round"], 3);
            // #115 now reports the local checkpoint pair. The listener's
            // sync/status frame ends in 03 01 00 01 03.
            assert_eq!(data[0]["hardfork"], serde_json::json!([1, 0]));
            assert_eq!(data[0]["hardfork_height"], 0);
        }
    }
    // Feed one round through the recovered ClientBlocks reader. Reject a
    // peer-only refusal, extra records, the wrong round and the wrong fork.
    let (body, _) = net_utils::tcp::read_frame(
        &mut wire("sync/blocks-1-3", "listener").as_slice(),
        30_000_000,
        30_000_000,
    )
    .unwrap();
    let clients = hl_node::client_block_sync::decode_client_blocks_reply_exact(&body, 30_000_000)
        .unwrap()
        .unwrap();
    let last = clients.last().unwrap();
    let parent =
        node_runtime::gossip_rpc::wire::replay_parent_projection(&last.block.header.parent);
    assert_eq!(parent.successor, 3);
    let response =
        |client| frame(&hl_node::client_block_sync::encode_client_blocks_reply(&[client]).unwrap());
    for (reply, wrong_fork, success) in [
        (wire("limits/stranger", "listener"), false, false),
        (wire("sync/blocks-1-3", "listener"), false, false),
        (response(&clients[0]), false, false),
        (response(last), true, false),
        (response(last), false, true),
    ] {
        let child = node(&dir).arg("latest").spawn().unwrap();
        let mut peer = accept(&listener);
        assert_eq!(read_frame(&mut peer), wire("sync/status", "dialer"));
        let [version, round] = parent.comparison_words;
        let head = net_utils::GossipRpcResponse::GossipStatus(Some(net_utils::GossipStatus {
            latest_height: 500,
            hardfork_height: 0,
            hardfork: net_utils::gossip::Hardfork {
                version: version ^ u64::from(wrong_fork),
                round,
            },
            latest_consensus_round: Some(3),
        }));
        peer.write_all(&frame(
            &bincode_fork::encode_to_vec(head, bincode_fork::standard()).unwrap(),
        ))
        .unwrap();
        drop(peer);
        let mut rpc = accept(&listener);
        assert_eq!(read_frame(&mut rpc), frame(&[0, 3, 3]));
        rpc.write_all(&reply).unwrap();
        drop(rpc);
        let out = child.wait_with_output().unwrap();
        if success {
            let rows = rows(out);
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[1]["kind"], "client_block");
            assert_eq!(rows[1]["round"], 3);
        } else {
            assert_eq!(out.status.code(), Some(4));
            assert_eq!(String::from_utf8(out.stdout).unwrap().lines().count(), 1);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn status_falls_back_to_the_next_configured_root() {
    use node_processes::ip;
    let dir = Dir::new("observe-fallback");
    let first = TcpListener::bind((ip(8), 4002)).unwrap();
    let second = TcpListener::bind((ip(9), 4002)).unwrap();
    let config = serde_json::json!({"chain":"Local","root_node_ips":[{"Ip":ip(8)},{"Ip":ip(9)}],
        "try_new_peers":true});
    fs::write(
        dir.0.join("override_gossip_config.json"),
        config.to_string(),
    )
    .unwrap();
    let child = node(&dir).arg("status").spawn().unwrap();
    for (listener, reply) in [
        (first, frame(&[2, 0])),
        (second, wire("sync/status", "listener")),
    ] {
        let mut peer = accept(&listener);
        assert_eq!(read_frame(&mut peer), wire("sync/status", "dialer"));
        peer.write_all(&reply).unwrap();
    }
    let data = rows(child.wait_with_output().unwrap());
    assert_eq!(data.len(), 1);
    assert_eq!(data[0]["latest_height"], 3);
    assert_eq!(data[0]["peer"], ip(9).to_string());
}

#[test]
fn split_and_default_greetings_fragmentation_lz4_and_corruption() {
    let dir = Dir::new("observe-stream");
    #[cfg(target_os = "linux")]
    let ip = node_processes::ip(5);
    #[cfg(not(target_os = "linux"))]
    let ip = Ipv4Addr::LOCALHOST;
    let listener = TcpListener::bind((ip, 4001)).unwrap();
    listener.set_nonblocking(true).unwrap();
    configure(&dir, ip, true);
    assert!(
        node(&dir)
            .args(["1", "--dry-run"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let child = node(&dir).arg("2").spawn().unwrap();
    let mut peer = accept(&listener);
    assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
    // INFERRED #115 RE-012-peer-ingress. A decode error drops this
    // connection at 0x5a66fb1 before the two-second wait at 0x5a66fbe.
    let start = Instant::now();
    peer.write_all(&frame(&[6])).unwrap();
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    let closed = start.elapsed();
    let mut peer = accept(&listener);
    let redial = start.elapsed();
    assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
    peer.write_all(&wire("live/greeting", "listener")).unwrap();
    for name in ["live/stream-split-tx-two", "live/stream-split-4"] {
        for part in wire(name, "listener").chunks(3) {
            peer.write_all(part).unwrap();
        }
    }
    let data = rows(child.wait_with_output().unwrap());
    eprintln!("failed greeting EOF at {closed:?}, redial at {redial:?}");
    assert!(closed < Duration::from_millis(1500));
    assert!(redial >= Duration::from_millis(1900));
    assert_eq!(data.len(), 2);
    assert_eq!(data[0]["tx_bytes"], 3);
    assert_eq!(data[1]["round"], 4);
    assert_eq!(data[1]["lz4"], true);
    assert!(data[1]["attachments"].is_null());
    assert_eq!(data[1]["trailing_bytes"], 0);
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    configure(&dir, ip, false);
    for invalid in [
        frame(&[9]),
        vec![0, 0, 0, 5, 0, 1],
        vec![0, 0, 0, 1, 1, 0],
        [10_000_001u32.to_be_bytes().as_slice(), &[0]].concat(),
        [
            4u32.to_be_bytes().as_slice(),
            &[1],
            &10_000_001u32.to_le_bytes(),
        ]
        .concat(),
        vec![],
    ] {
        let child = node(&dir).arg("1").spawn().unwrap();
        let mut peer = accept(&listener);
        assert_eq!(read_frame(&mut peer), wire("sync/greeting-0", "dialer"));
        if invalid.is_empty() {
            peer.write_all(&frame(&[4])).unwrap();
        } else {
            peer.write_all(&frame(&[3])).unwrap();
            peer.write_all(&invalid).unwrap();
        }
        drop(peer);
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(4));
        assert!(out.stdout.is_empty());
    }
    assert!(!dir.0.join("data").exists());
}

// Always reap follow, even when an assertion or a deadline fails.
#[cfg(target_os = "linux")]
struct Follower(std::process::Child);

#[cfg(target_os = "linux")]
impl Drop for Follower {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn follow_retries_the_old_list_on_refusal_and_reloads_after_disconnect() {
    use node_processes::ip;
    let dir = Dir::new("observe-reload");
    let first = TcpListener::bind((ip(25), 4001)).unwrap();
    let replacement = TcpListener::bind((ip(26), 4001)).unwrap();
    let rpc = TcpListener::bind((ip(26), 4002)).unwrap();
    rpc.set_nonblocking(true).unwrap();
    configure(&dir, ip(25), false);
    let _guard = Follower(node(&dir).arg("follow").spawn().unwrap());
    let mut peer = accept(&first);
    assert_eq!(read_frame(&mut peer), wire("sync/greeting-0", "dialer"));
    let path = dir.0.join("override_gossip_config.json");
    let stamp = fs::metadata(&path).unwrap().modified().unwrap();
    configure(&dir, ip(26), true);
    fs::File::open(path)
        .unwrap()
        .set_modified(stamp + Duration::from_secs(2))
        .unwrap();
    peer.write_all(&frame(&[4])).unwrap();
    drop(peer);
    // The refusal wait alone outlasts the file gate. The old root and
    // greeting must survive it until a connected session finishes.
    let mut peer = accept(&first);
    assert_eq!(read_frame(&mut peer), wire("sync/greeting-0", "dialer"));
    peer.write_all(&frame(&[3])).unwrap();
    drop(peer);
    let mut peer = accept(&replacement);
    assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
    peer.write_all(&frame(&[4])).unwrap();
    drop(peer);
    // try_new_peers is true in the replacement, but the command did
    // not request discovery. A second greeting brackets the RPC check.
    assert_eq!(
        read_frame(&mut accept(&replacement)),
        wire("live/greeting", "dialer")
    );
    assert_eq!(
        rpc.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[cfg(target_os = "linux")]
#[test]
fn callbacks_cover_discovery_but_switch_to_the_new_peer_before_its_greeting() {
    use bincode_fork::{encode_to_vec, standard};
    use net_utils::{GossipRpcResponse, PeerEntry};
    use node_processes::{dial, exchange, ip};
    let dir = Dir::new("callback-discovery");
    let root = TcpListener::bind((ip(31), 4001)).unwrap();
    let rpc = TcpListener::bind((ip(31), 4002)).unwrap();
    let next = TcpListener::bind((ip(32), 4001)).unwrap();
    configure(&dir, ip(31), true);
    let mut child = Follower(
        node(&dir)
            .args([
                "1",
                "--discover-gossip",
                "--gossip-bind",
                &ip(30).to_string(),
            ])
            .spawn()
            .unwrap(),
    );
    let mut peer = accept(&root);
    assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
    peer.write_all(&frame(&[4])).unwrap();
    drop(peer);
    let mut lookup = accept(&rpc);
    assert_eq!(read_frame(&mut lookup), frame(&[1]));
    let check = |from| {
        let mut s = dial(Some(from), 30, 4002);
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        exchange(&mut s, &[1])
    };
    // The state of the outbound exchange determines exactly which peer
    // can make a return check. No dependence on polling a sleep interval.
    println!("selected root lost the greeting, outbound Peers is pending");
    assert_eq!(check(31), Some(frame(&[1, 0])));
    assert_eq!(check(32), None);
    drop(dial(Some(31), 30, 4001));
    let referrals = GossipRpcResponse::Peers(vec![PeerEntry {
        ip: ip(32),
        is_validator: true,
        value: 0,
    }]);
    lookup
        .write_all(&frame(&encode_to_vec(referrals, standard()).unwrap()))
        .unwrap();
    drop(lookup);
    let mut peer = accept(&next);
    assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
    assert_eq!(check(31), None);
    assert_eq!(check(32), Some(frame(&[1, 0])));
    println!("callback source changed from the root to the selected referral");
    peer.write_all(&wire("live/greeting", "listener")).unwrap();
    peer.write_all(&wire("live/stream-split-tx-two", "listener"))
        .unwrap();
    assert!(child.0.wait().unwrap().success());
    let mut line = String::new();
    child
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut line)
        .unwrap();
    let row: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(row["peer"], ip(32).to_string());
    assert_eq!(row["tx_bytes"], 3);
    for port in [4001, 4002] {
        assert!(TcpStream::connect((ip(30), port)).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn only_the_selected_root_can_check_both_ports_and_follow_reconnects() {
    use node_processes::{dial, ip};
    let dir = Dir::new("observe-callback");
    let listener = TcpListener::bind((ip(2), 4001)).unwrap();
    configure(&dir, ip(2), false);
    let mut child = node(&dir)
        .args(["follow", "--gossip-bind", &ip(1).to_string()])
        .spawn()
        .unwrap();
    let input = std::io::BufReader::new(child.stdout.take().unwrap());
    let _follower = Follower(child);
    let (send, lines) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for line in std::io::BufRead::lines(input) {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    let mut pending = None::<TcpStream>;
    for round in [3, 4] {
        let mut peer = accept(&listener);
        assert_eq!(peer.peer_addr().unwrap().ip(), ip(1));
        assert_eq!(read_frame(&mut peer), wire("sync/greeting-0", "dialer"));
        if let Some(mut call) = pending.take() {
            // This RPC started before the live socket disconnected.
            call.write_all(&[1]).unwrap();
            assert_eq!(read_frame(&mut call), frame(&[1, 0]));
            println!("completed a partial Peers request across a live reconnect");
        }
        let mut other = dial(Some(3), 1, 4002);
        other
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(matches!(other.read(&mut [0]), Ok(0)));
        let mut wrong = dial(Some(2), 1, 4002);
        wrong
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        wrong.write_all(&wire("sync/status", "dialer")).unwrap();
        assert_eq!(wrong.read(&mut [0]).unwrap(), 0);
        let mut check = dial(Some(2), 1, 4002);
        check
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        check.write_all(&frame(&[1])).unwrap();
        assert_eq!(read_frame(&mut check), frame(&[1, 0]));
        drop(dial(Some(2), 1, 4001));
        if round == 3 {
            let mut call = dial(Some(2), 1, 4002);
            call.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            call.write_all(&[0, 0, 0, 1, 0]).unwrap();
            pending = Some(call);
        }
        peer.write_all(&frame(&[3])).unwrap();
        peer.write_all(&wire(&format!("live/stream-default-{round}"), "listener"))
            .unwrap();
        drop(peer);
        let line = lines.recv_timeout(Duration::from_secs(8)).unwrap().unwrap();
        let row: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(row["round"], round);
        assert_eq!(row["verified"], false);
    }
}

// Both ends run the reconstructed code. Unlike a scripted greeting, this server
// actually verifies the caller on 4002 and 4001 before it will send a block.
#[cfg(target_os = "linux")]
#[test]
fn the_reconstructed_listener_admits_an_observer_and_delivers_a_client() {
    use node_processes::{cluster, genesis, ip};
    use std::sync::{Arc, RwLock};
    let cluster = cluster();
    let source = genesis("observe-source", &cluster);
    let engine = Arc::new(RwLock::new(source.open()));
    // Use a distinct listener address. A return dial from the kernel's
    // default loopback address would be an unselected source.
    let relay = hl_node::loopback_sync::serve(ip(8), &engine).unwrap();
    let observer = Dir::new("observe-real");
    configure(&observer, ip(8), false);
    let mut child = node(&observer)
        .args(["1", "--gossip-bind", &ip(7).to_string()])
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
    println!("selected non-default listener answered both return checks");
    let (clients, _) = cluster.build_qc_chain(
        cluster.genesis_qc(),
        vec![vec![b"one".to_vec()], vec![]],
        &[0, 1, 2],
    );
    engine
        .write()
        .unwrap()
        .apply_verified_clients(clients.clone(), &cluster.execution())
        .unwrap();
    relay.block(&clients[0]).unwrap();
    let observed = rows(child.wait_with_output().unwrap());
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0]["kind"], "block");
    assert_eq!(observed[0]["round"], 1);
    assert_eq!(observed[0]["trailing_bytes"], 0);
    assert!(!observer.0.join("data").exists());
}

// #115 0x4fac710, 0x2ad42b3, 0x4fac629, 0x4fb52e0. Initial membership
// is distinct from the bit published by the first periodic verification.
#[cfg(target_os = "linux")]
#[test]
fn periodic_checks_publish_the_peer_flag_then_release_a_failed_stream() {
    use bincode_fork::{encode_to_vec, standard};
    use net_utils::{GossipRpcResponse, PeerEntry};
    use node_processes::{cluster, dial, exchange, genesis, ip};
    use std::sync::{Arc, RwLock};

    let source = genesis("return-checks", &cluster());
    let engine = Arc::new(RwLock::new(source.open()));
    let _relay = hl_node::loopback_sync::serve(ip(34), &engine).unwrap();
    let rpc = TcpListener::bind((ip(35), 4002)).unwrap();
    let gossip = TcpListener::bind((ip(35), 4001)).unwrap();
    let mut stream = dial(Some(35), 34, 4001);
    stream
        .write_all(&wire("sync/greeting-0", "dialer"))
        .unwrap();
    let check = || {
        let mut request = accept(&rpc);
        assert_eq!(request.peer_addr().unwrap().ip(), ip(34));
        assert_eq!(read_frame(&mut request), frame(&[1]));
        request.write_all(&frame(&[1, 0])).unwrap();
        let mut connection = accept(&gossip);
        assert_eq!(connection.peer_addr().unwrap().ip(), ip(34));
        assert_eq!(connection.read(&mut [0]).unwrap(), 0);
    };
    let peers = || {
        let mut query = dial(Some(36), 34, 4002);
        exchange(&mut query, &[1]).unwrap()
    };
    let listed = |verified| {
        let entry = PeerEntry {
            ip: ip(35),
            is_validator: verified,
            value: 1,
        };
        frame(&encode_to_vec(GossipRpcResponse::Peers(vec![entry]), standard()).unwrap())
    };
    let wait_for = |expected| {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let actual = peers();
            if actual == expected {
                return;
            }
            assert!(Instant::now() < deadline, "stale peer table: {actual:?}");
            thread::sleep(Duration::from_millis(20));
        }
    };
    check();
    assert_eq!(read_frame(&mut stream), frame(&[3]));
    assert_eq!(peers(), listed(false));
    println!("admitted one unverified stream");
    let start = Instant::now();
    check();
    assert!(start.elapsed() >= Duration::from_secs(9));
    wait_for(listed(true));
    println!("verified one stream after {:?}", start.elapsed());
    let mut request = accept(&rpc);
    assert_eq!(request.peer_addr().unwrap().ip(), ip(34));
    assert_eq!(read_frame(&mut request), frame(&[1]));
    request.write_all(&frame(&[255])).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    wait_for(frame(&[1, 0]));
    assert_eq!(
        gossip.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    println!(
        "malformed periodic reply removed the stream after {:?}",
        start.elapsed()
    );
}

// INFERRED #115 RE-012-peer-ingress. The listener at 0x5a5dc16 exempts
// exactly 127.0.0.1. A listening follower on another address must first
// be admitted, even when its operating system would choose localhost.
#[cfg(target_os = "linux")]
#[test]
fn catch_up_before_admission_gets_the_peer_only_reply() {
    use hl_node::loopback_sync::serve_client_blocks;
    use node_processes::{Node, cluster, extend, genesis, ip};
    use std::sync::{Arc, RwLock};
    let cluster = cluster();
    let source = genesis("before-admission", &cluster);
    let target = genesis("unadmitted", &cluster);
    extend(&source, &cluster, cluster.genesis_qc(), vec![vec![]]);
    let engine = Arc::new(RwLock::new(source.open()));
    // No 4001 server or child registry on this peer.
    let _server = serve_client_blocks(ip(80), &engine).unwrap();
    let node = Node::start(&target, Some(81), &[80]);
    let line = node.wait_for(&format!("loopback peer {}: ", ip(80)));
    println!("{line}");
    assert!(line.ends_with("unavailable: Peer-only request"), "{line}");
    drop(node);
    assert_eq!(target.open().latest_height(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn catch_up_after_admission_keeps_the_live_address_on_every_port() {
    use hl_node::loopback_sync::serve_client_blocks;
    use node_processes::{Node, cluster, dial, extend, genesis, ip};
    use std::sync::{Arc, RwLock};
    let cluster = cluster();
    let source = genesis("admission-source", &cluster);
    let target = genesis("admission-target", &cluster);
    let (root, ..) = extend(&source, &cluster, cluster.genesis_qc(), vec![vec![]]);
    let engine = Arc::new(RwLock::new(source.open()));
    let _server = serve_client_blocks(ip(82), &engine).unwrap();
    let listen = |port| TcpListener::bind((ip(83), port)).unwrap();
    let (gossip, rpc, claim) = (listen(4001), listen(4002), listen(3999));
    // Keep the concurrent fallback probe off the live peer. The override
    // selects the stream, while the fixed list supplies only fallback probes.
    let config = serde_json::json!({"chain":"Testnet","root_node_ips":[{"Ip":ip(83)}],
        "split_client_blocks":false,"try_new_peers":false,"reserved_peer_ips":[]});
    fs::write(
        target.0.join("override_gossip_config.json"),
        config.to_string(),
    )
    .unwrap();
    let node = Node::start(&target, Some(84), &[85]);
    let mut stream = accept(&gossip);
    let from = stream.peer_addr().unwrap().ip();
    assert_eq!(from, ip(84));
    read_frame(&mut stream);
    stream.write_all(&frame(&[3])).unwrap();
    let mut sources = Vec::new();
    for (listener, port, expected) in [
        (&rpc, 4002, Some(frame(&[2]))),
        (&claim, 3999, None),
        (&rpc, 4002, Some(frame(&[0, 1, 1]))),
    ] {
        let mut client = accept(listener);
        sources.push(client.peer_addr().unwrap().ip());
        let request = read_frame(&mut client);
        if let Some(expected) = expected {
            assert_eq!(request, expected);
        }
        // Use the fixture's own node to encode the responses.
        let mut fixture = dial(None, 82, port);
        fixture.write_all(&request).unwrap();
        client.write_all(&read_frame(&mut fixture)).unwrap();
    }
    println!("live={from} status, claim, blocks={sources:?}");
    assert_eq!(sources, [from; 3]);
    node.wait_for(&format!(
        "synced to height=1 abci_root={root} from {}",
        ip(83)
    ));
    drop(node);
    assert_eq!(target.open().verified_client_bounds(), Some((0, 1)));
}

// INFERRED #115 RE-012-peer-ingress. Run the registered handler's
// actual return dial through both sockets, without any public peer.
#[cfg(target_os = "linux")]
fn return_check(
    server: u8,
    peer: u8,
    run: impl FnOnce(&dyn Fn() -> (TcpStream, TcpStream), &TcpListener),
) {
    use node_processes::{Node, cluster, dial, genesis, ip};
    let source = genesis(&format!("check-{server}"), &cluster());
    let _node = Node::start(&source, Some(server), &[]);
    let rpc = TcpListener::bind((ip(peer), 4002)).unwrap();
    let gossip = TcpListener::bind((ip(peer), 4001)).unwrap();
    let start = || {
        let mut stream = dial(Some(peer), server, 4001);
        stream
            .write_all(&wire("sync/greeting-0", "dialer"))
            .unwrap();
        let mut request = accept(&rpc);
        assert_eq!(request.peer_addr().unwrap().ip(), ip(server));
        assert_eq!(read_frame(&mut request), frame(&[1]));
        (stream, request)
    };
    run(&start, &gossip);
}

#[cfg(target_os = "linux")]
#[test]
fn return_check_uses_the_peers_wire_and_decode_budgets() {
    use bincode_fork::{encode_to_vec, standard};
    use net_utils::{GossipRpcResponse, PeerEntry, tcp::encode_frame};
    let rows = |count| {
        let entries = (0..count)
            .map(|i: u16| PeerEntry {
                ip: Ipv4Addr::new(127, 44, (i >> 8) as u8, i as u8),
                is_validator: false,
                value: u64::MAX,
            })
            .collect();
        encode_to_vec(GossipRpcResponse::Peers(entries), standard()).unwrap()
    };
    // 0x232cdc5 charges 24 bytes per row plus 12 for tag and count.
    // 417 rows exceed the decoder budget, even with a short wire frame.
    return_check(86, 87, |start, gossip| {
        let mut body = rows(416);
        assert!((4097..10_000).contains(&body.len()));
        let too_many = rows(417);
        assert!(too_many.len() < 10_000);
        body.resize(10_000, 0); // #115 accepts a complete prefix.
        let mut over = body.clone();
        over.push(0);
        for reply in [
            frame(&too_many),
            frame(&over),
            encode_frame(&over, 4002).unwrap().0,
        ] {
            let (mut stream, mut check) = start();
            check.write_all(&reply).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        }
        gossip.set_nonblocking(true).unwrap();
        assert_eq!(
            gossip.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        println!("rejected 417 rows, 10001 raw bytes and 10001 decoded bytes");
        let (compressed, lz4) = encode_frame(&body, 4002).unwrap();
        assert!(lz4);
        for reply in [frame(&body), compressed] {
            let (mut stream, mut check) = start();
            check.write_all(&reply).unwrap();
            assert_eq!(read_frame(&mut stream), frame(&[3]));
            assert_eq!(accept(gossip).read(&mut [0]).unwrap(), 0);
            println!(
                "accepted 416 rows in 10000 decoded bytes, wire body {}",
                reply.len() - 5
            );
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
fn return_check_shares_one_deadline_across_header_and_body() {
    return_check(88, 89, |start, gossip| {
        let reply = frame(&[1, 0]);
        let (mut stream, mut check) = start();
        let at = Instant::now();
        check.write_all(&reply[..2]).unwrap();
        thread::sleep(Duration::from_millis(5500));
        check.write_all(&reply[2..]).unwrap();
        assert_eq!(read_frame(&mut stream), frame(&[3]));
        assert_eq!(accept(gossip).read(&mut [0]).unwrap(), 0);
        println!("accepted delayed Peers reply after {:?}", at.elapsed());
        drop(stream);
        let (mut stream, mut check) = start();
        let at = Instant::now();
        check.write_all(&reply[..2]).unwrap();
        thread::sleep(Duration::from_secs(4));
        check.write_all(&reply[2..5]).unwrap();
        thread::sleep(Duration::from_secs(4));
        check.write_all(&reply[5..6]).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        let elapsed = at.elapsed();
        println!("incomplete Peers reply closed after {elapsed:?}");
        assert!((9.8..12.0).contains(&elapsed.as_secs_f64()));
        assert_eq!(
            gossip.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    });
}

#[cfg(target_os = "linux")]
#[test]
fn only_opted_in_streams_use_one_hop_after_a_failed_greeting() {
    use bincode_fork::{encode_to_vec, standard};
    use net_utils::{GossipRpcResponse, PeerEntry};
    use node_processes::ip;
    let dir = Dir::new("observe-discovery");
    let root = ip(21);
    let other = ip(22);
    let listener = TcpListener::bind((root, 4001)).unwrap();
    let rpc = TcpListener::bind((root, 4002)).unwrap();
    let stream = TcpListener::bind((other, 4001)).unwrap();
    configure(&dir, root, true);
    let run = |args: &[&str]| node(&dir).args(args).output().unwrap().status.code();
    for args in [
        vec!["status", "--discover-gossip", "--dry-run"],
        vec!["1", "--discover-gossip=false", "--dry-run"],
        vec!["1", "--discover-gossip", "--discover-gossip", "--dry-run"],
    ] {
        assert_eq!(run(&args), Some(2));
    }
    assert_eq!(run(&["1", "--discover-gossip", "--dry-run"]), Some(0));
    rpc.set_nonblocking(true).unwrap();
    // Server full without opt-in, then rate-limited even with opt-in.
    for kind in [4, 5] {
        let mut command = node(&dir);
        command.arg("1");
        if kind == 5 {
            command.arg("--discover-gossip");
        }
        let child = command.spawn().unwrap();
        let mut peer = accept(&listener);
        assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
        peer.write_all(&frame(&[kind])).unwrap();
        drop(peer);
        assert_eq!(child.wait_with_output().unwrap().status.code(), Some(4));
        assert_eq!(
            rpc.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    let child = node(&dir).args(["1", "--discover-gossip"]).spawn().unwrap();
    let mut peer = accept(&listener);
    assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
    peer.write_all(&frame(&[4])).unwrap();
    drop(peer);
    let mut peer = accept(&rpc);
    assert_eq!(read_frame(&mut peer), frame(&[1]));
    let row = |ip, is_validator| PeerEntry {
        ip,
        is_validator,
        value: 0,
    };
    let peers = GossipRpcResponse::Peers(vec![
        row(root, true),
        row(ip(23), true),
        row(ip(23), false),
        row(Ipv4Addr::new(192, 0, 2, 1), true),
        row(other, true),
    ]);
    peer.write_all(&frame(&encode_to_vec(peers, standard()).unwrap()))
        .unwrap();
    drop(peer);
    let mut peer = accept(&stream);
    assert_eq!(read_frame(&mut peer), wire("live/greeting", "dialer"));
    peer.write_all(&wire("live/greeting", "listener")).unwrap();
    peer.write_all(&wire("live/stream-split-tx-two", "listener"))
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Peers: decoded=4 queued=1"), "{err}");
    println!("{err}");
    let data = rows(out);
    assert_eq!(data.len(), 1);
    assert_eq!(data[0]["peer"], other.to_string());
    assert_eq!(data[0]["tx_bytes"], 3);
}
