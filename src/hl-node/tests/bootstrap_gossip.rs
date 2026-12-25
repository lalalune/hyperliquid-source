#![cfg(unix)]
//! INFERRED #115 RE-012-peer-ingress. Only loopback sockets. No signer keys.
mod node_processes;

use bincode_fork::{ByteVec, encode_to_vec, standard};
use net_utils::{AbciStreamGreeting, GreetingHash, gossip::BroadcastGroup};
use node_processes::{Dir, frame, greeting, read_frame};
use node115_abci::abci_hash::compute_linked_l1_digest;
use serde_json::json;
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
const IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 81);
#[cfg(not(target_os = "linux"))]
const IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

static STATE_PORT: Mutex<()> = Mutex::new(());

fn node(dir: &Dir, chain: &str) -> Command {
    let cfg = json!({"chain":chain,"root_node_ips":[{"Ip":IP}],
        "split_client_blocks":true,"try_new_peers":true});
    fs::write(dir.0.join("override_gossip_config.json"), cfg.to_string()).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    cmd.current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            chain,
            "run-non-validator",
            "--bootstrap-gossip",
            "snapshot",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

#[test]
fn first_batch_requires_bootstrap_and_an_independent_signed_release() {
    let dir = Dir::new("bootstrap-first");
    fs::write(
        dir.0.join("node_metadata.json"),
        include_bytes!("../../../artifacts/node/115/node_metadata.json"),
    )
    .unwrap();
    for flags in [
        &["--verify-first-batch"][..],
        &[
            "--verify-first-batch",
            "--verify-first-batch",
            "--gossip-release",
            "115",
        ],
        &["--verify-first-batch=false", "--gossip-release", "115"],
        &["--verify-batches", "2"],
        &["--gossip-release", "115", "--verify-batches"],
        &["--gossip-release", "115", "--verify-batches=0"],
        &["--gossip-release", "115", "--verify-batches=follow"],
        &[
            "--gossip-release",
            "115",
            "--verify-batches=1",
            "--verify-batches=2",
        ],
        &[
            "--gossip-release",
            "115",
            "--verify-first-batch",
            "--verify-batches=2",
        ],
    ] {
        let out = node(&dir, "Mainnet")
            .args(flags)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
    let unpaired = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            "Mainnet",
            "run-non-validator",
            "--observe-gossip",
            "status",
            "--verify-first-batch",
            "--gossip-release",
            "115",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(unpaired.status.code(), Some(2), "{unpaired:?}");
    let multi = node(&dir, "Mainnet")
        .args([
            "--verify-batches",
            "3",
            "--gossip-release",
            "115",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(multi.status.success(), "{multi:?}");
    assert!(!dir.0.join("snapshot").exists());
    for (index, code) in [("115", 0), ("116", 4)] {
        let out = node(&dir, "Mainnet")
            .args([
                "--verify-first-batch",
                "--gossip-release",
                index,
                "--dry-run",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        assert!(out.stdout.is_empty());
        if code == 0 {
            assert!(
                String::from_utf8_lossy(&out.stderr)
                    .contains("signed release index=115 hardfork=109")
            );
        }
        assert!(!dir.0.join("snapshot").exists());
    }
}

#[test]
fn state_budget_is_local_to_bootstrap_and_signed_directory_verification() {
    let dir = Dir::new("state-budget");
    for (args, expected) in [
        (vec![], "268435456"),
        (vec!["--gossip-state-bytes", "1"], "1"),
        (vec!["--gossip-state-bytes=4000000000"], "4000000000"),
    ] {
        let out = node(&dir, "Testnet")
            .args(args)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains(&format!("state_limit={expected} evm_limit=268435456"))
        );
    }
    for args in [
        vec!["--gossip-state-bytes"],
        vec!["--gossip-state-bytes=0"],
        vec!["--gossip-state-bytes=-1"],
        vec!["--gossip-state-bytes=4000000001"],
        vec!["--gossip-state-bytes=18446744073709551616"],
        vec!["--gossip-state-bytes=1", "--gossip-state-bytes", "2"],
    ] {
        let out = node(&dir, "Testnet")
            .args(args)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
    let saved = dir.0.join("saved");
    fs::create_dir(&saved).unwrap();
    let proof = encode_to_vec(empty_votes(), standard()).unwrap();
    let blob = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
    );
    fs::write(saved.join("greeting_hash.bin"), &proof).unwrap();
    fs::write(saved.join("state.rmp"), blob).unwrap();
    fs::write(saved.join("receipt.json"), br#"{"state_limit":4000000000}"#).unwrap();
    let total = proof.len() + blob.len();
    for (mode, source, budget, exit, reason) in [
        ("--observe-gossip", "status", total, 2, ""),
        ("--verify-gossip", "saved/state.rmp", total, 2, ""),
        (
            "--verify-gossip",
            "saved",
            proof.len() - 1,
            4,
            "oversize saved",
        ),
        ("--verify-gossip", "saved", total - 1, 4, "oversize saved"),
        ("--verify-gossip", "saved", total, 4, "L1 hash no quorum"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args([
                "--chain",
                "Testnet",
                "run-non-validator",
                mode,
                source,
                "--gossip-state-bytes",
                &budget.to_string(),
                "--dry-run",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(exit), "{out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "{out:?}"
        );
    }
    assert!(!dir.0.join("snapshot").exists());
}

fn empty_votes() -> GreetingHash {
    GreetingHash::Signatures {
        first: [0; 32],
        left: vec![],
        right: vec![],
        last: [0; 32],
    }
}

#[test]
#[ignore = "transmits 256 MiB and holds both frame and decoded blob"]
fn large_state_requires_opt_in_and_still_requires_quorum() {
    let _port = STATE_PORT.lock().unwrap();
    let dir = Dir::new("large-state");
    let listener = TcpListener::bind((IP, 4001)).unwrap();
    listener.set_nonblocking(true).unwrap();
    // Stream the Kind0 tag, ByteVec length, blob, height and empty votes.
    let n: u64 = 256 << 20;
    let mut prefix = vec![0];
    prefix.extend(encode_to_vec(n, standard()).unwrap());
    let mut suffix = vec![14];
    suffix.extend(encode_to_vec(empty_votes(), standard()).unwrap());
    let size = n as u32 + (prefix.len() + suffix.len()) as u32;
    for raised in [false, true] {
        let mut command = node(&dir, "Testnet");
        if raised {
            command.arg("--gossip-state-bytes=300000000");
        }
        let mut child = command.spawn().unwrap();
        let mut stream = state_socket(
            &listener,
            &mut child,
            Instant::now() + Duration::from_secs(20),
        );
        stream
            .set_write_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        stream.write_all(&size.to_be_bytes()).unwrap();
        stream.write_all(&[0]).unwrap();
        if raised {
            stream.write_all(&prefix).unwrap();
            let block = vec![0x42; 1 << 20];
            for _ in 0..256 {
                stream.write_all(&block).unwrap();
            }
            stream.write_all(&suffix).unwrap();
        }
        drop(stream);
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        println!("state frame bytes={size} raised={raised}\n{err}");
        assert_eq!(out.status.code(), Some(4));
        assert!(
            err.contains(if raised {
                "L1 hash no quorum"
            } else {
                "over limit"
            }),
            "{err}"
        );
        assert!(!err.contains("state greeting exchange failed"));
        assert!(out.stdout.is_empty());
        assert!(!dir.0.join("snapshot").exists());
    }
}

#[test]
fn startup_evm_budget_requires_explicit_bootstrap_and_respects_the_native_ceiling() {
    let dir = Dir::new("evm-budget");
    for (args, limit) in [
        (vec![], "268435456"),
        (vec!["--bootstrap-evm-bytes", "1"], "1"),
        (vec!["--bootstrap-evm-bytes=99999999999"], "99999999999"),
    ] {
        let out = node(&dir, "Testnet")
            .args(args)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(&format!("evm_limit={limit}\n")), "{err}");
    }
    for args in [
        vec!["--bootstrap-evm-bytes"],
        vec!["--bootstrap-evm-bytes=0"],
        vec!["--bootstrap-evm-bytes=-1"],
        vec!["--bootstrap-evm-bytes=100000000000"],
        vec!["--bootstrap-evm-bytes=18446744073709551616"],
        vec!["--bootstrap-evm-bytes=1", "--bootstrap-evm-bytes", "2"],
    ] {
        let out = node(&dir, "Testnet")
            .args(args)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
    let unpaired = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            "Testnet",
            "run-non-validator",
            "--observe-gossip",
            "status",
            "--bootstrap-evm-bytes",
            "55",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(unpaired.status.code(), Some(2), "{unpaired:?}");
    assert!(!dir.0.join("snapshot").exists());
}

#[test]
fn startup_rejects_mixed_modes_unsigned_policy_and_existing_destinations() {
    let dir = Dir::new("bootstrap-guard");
    let out = dir.0.join("snapshot");
    let dry = node(&dir, "Testnet").arg("--dry-run").output().unwrap();
    assert!(dry.status.success(), "{dry:?}");
    assert!(!out.exists());
    for extra in [
        &["--discover-gossip", "--discover-gossip"][..],
        &["--discover-gossip=false"],
        &["--observe-gossip", "watch"],
        &["--verify-gossip", "s.rmp"],
        &["--checkpoint-root", "00"],
        &["--data-dir", "engine"],
    ] {
        let res = node(&dir, "Testnet")
            .args(extra)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(2), "{res:?}");
    }
    assert_eq!(
        node(&dir, "Local")
            .arg("--dry-run")
            .output()
            .unwrap()
            .status
            .code(),
        Some(4)
    );
    let policy = dir.0.join("node_artifact_2.json");
    fs::write(&policy, br#"{"hvs":{},"a":[],"b":[]}"#).unwrap();
    let res = node(&dir, "Testnet").arg("--dry-run").output().unwrap();
    assert_eq!(res.status.code(), Some(4));
    assert!(
        String::from_utf8_lossy(&res.stderr).contains("invalid signatures"),
        "{res:?}"
    );
    fs::remove_file(policy).unwrap();
    fs::create_dir(&out).unwrap();
    fs::write(out.join("state.rmp"), b"unchanged").unwrap();
    let res = node(&dir, "Testnet").output().unwrap();
    assert_eq!(res.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&res.stderr).contains("new directory"));
    assert_eq!(fs::read(out.join("state.rmp")).unwrap(), b"unchanged");
}

fn accept_socket(listener: &TcpListener, child: &mut Child, deadline: Instant) -> TcpStream {
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "node stopped before startup exchange"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("accept {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn state_socket(listener: &TcpListener, child: &mut Child, deadline: Instant) -> TcpStream {
    let mut stream = accept_socket(listener, child, deadline);
    assert_eq!(
        read_frame(&mut stream),
        frame(&greeting(true, BroadcastGroup::Default))
    );
    stream
}

#[test]
fn peers_retries_refused_dial_but_never_replays_after_eof() {
    use std::io::{BufRead, BufReader, Read};
    let _port = STATE_PORT.lock().unwrap();
    let dir = Dir::new("state-peers-redial");
    let state = TcpListener::bind((IP, 4001)).unwrap();
    state.set_nonblocking(true).unwrap();
    let mut child = node(&dir, "Testnet")
        .arg("--discover-gossip")
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut first = state_socket(&state, &mut child, deadline);
    let start = Instant::now();
    first.write_all(&frame(&[4])).unwrap();
    drop(first);
    // A bound but inactive socket can stall a dial on macOS. Keep
    // 4002 closed until the child has observed the first refusal.
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut trace = String::new();
    while !trace.contains("Peers dial failed") {
        assert_ne!(stderr.read_line(&mut trace).unwrap(), 0, "{trace}");
    }
    let rpc = TcpListener::bind((IP, 4002)).unwrap();
    rpc.set_nonblocking(true).unwrap();
    let mut peer = accept_socket(&rpc, &mut child, deadline);
    assert!(start.elapsed() >= Duration::from_secs(2));
    assert_eq!(read_frame(&mut peer), frame(&[1]));
    println!("Peers request after {:?}", start.elapsed());
    drop(peer);
    let output = child.wait_with_output().unwrap();
    stderr.read_to_string(&mut trace).unwrap();
    println!("{trace}");
    assert!(trace.contains("startup discovery failed"), "{trace}");
    assert_eq!(output.status.code(), Some(4));
    assert_eq!(
        rpc.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(output.stdout.is_empty());
    assert!(!dir.0.join("snapshot").exists());
}

#[test]
fn startup_discovery_requires_both_settings_and_skips_rate_limits() {
    let _port = STATE_PORT.lock().unwrap();
    let dir = Dir::new("state-peers-gate");
    let listener = TcpListener::bind((IP, 4001)).unwrap();
    let rpc = TcpListener::bind((IP, 4002)).unwrap();
    listener.set_nonblocking(true).unwrap();
    rpc.set_nonblocking(true).unwrap();
    let mut disabled = node(&dir, "Testnet");
    let path = dir.0.join("override_gossip_config.json");
    let mut cfg: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cfg["try_new_peers"] = json!(false);
    fs::write(path, cfg.to_string()).unwrap();
    let out = disabled
        .args(["--discover-gossip", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("try_new_peers"));
    for (enabled, refusal) in [(false, 4), (true, 5), (true, 4)] {
        let mut command = node(&dir, "Testnet");
        if enabled {
            command.arg("--discover-gossip");
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut state = state_socket(&listener, &mut child, deadline);
        state.write_all(&frame(&[refusal])).unwrap();
        drop(state);
        if enabled && refusal == 4 {
            let mut lookup = accept_socket(&rpc, &mut child, deadline);
            assert_eq!(read_frame(&mut lookup), frame(&[1]));
            // Status(None) is valid on the wire but cannot supply a referral.
            lookup.write_all(&frame(&[2, 0])).unwrap();
        }
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        println!("{err}");
        assert_eq!(out.status.code(), Some(4), "{err}");
        assert_eq!(err.contains("expected Peers"), enabled && refusal == 4);
        assert_eq!(
            rpc.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(out.stdout.is_empty());
        assert!(!dir.0.join("snapshot").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn startup_follows_one_flagged_peer_and_rechecks_the_greeting() {
    use net_utils::{GossipRpcResponse, PeerEntry};
    use std::io::Read;
    let _port = STATE_PORT.lock().unwrap();
    let dir = Dir::new("state-peers");
    let other = Ipv4Addr::new(127, 0, 0, 82);
    let local = Ipv4Addr::new(127, 0, 0, 83);
    let root = TcpListener::bind((IP, 4001)).unwrap();
    let rpc = TcpListener::bind((IP, 4002)).unwrap();
    let next = TcpListener::bind((other, 4001)).unwrap();
    let next_rpc = TcpListener::bind((other, 4002)).unwrap();
    for socket in [&root, &rpc, &next, &next_rpc] {
        socket.set_nonblocking(true).unwrap();
    }
    let mut child = node(&dir, "Testnet")
        .args(["--discover-gossip", "--gossip-bind", &local.to_string()])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut first = state_socket(&root, &mut child, deadline);
    assert_eq!(first.peer_addr().unwrap().ip(), local);
    first.write_all(&frame(&[4])).unwrap();
    let mut lookup = accept_socket(&rpc, &mut child, deadline);
    assert_eq!(first.read(&mut [0]).unwrap(), 0);
    assert_eq!(lookup.peer_addr().unwrap().ip(), local);
    assert_eq!(read_frame(&mut lookup), frame(&[1]));
    let row = |ip, is_validator| PeerEntry {
        ip,
        is_validator,
        value: 0,
    };
    let duplicate = Ipv4Addr::new(127, 0, 0, 84);
    let peers = GossipRpcResponse::Peers(vec![
        row(IP, true),
        row(local, true),
        row(duplicate, true),
        row(duplicate, false),
        row(Ipv4Addr::new(192, 0, 2, 9), true),
        row(other, true),
    ]);
    let start = Instant::now();
    lookup
        .write_all(&frame(&encode_to_vec(peers, standard()).unwrap()))
        .unwrap();
    drop(lookup);
    let mut referred = state_socket(&next, &mut child, deadline);
    assert!(start.elapsed() >= Duration::from_secs(5));
    assert_eq!(referred.peer_addr().unwrap().ip(), local);
    let reply = AbciStreamGreeting::Kind0 {
        blob: ByteVec(vec![1]),
        height: 14,
        hash: Box::new(empty_votes()),
    };
    referred
        .write_all(&frame(&encode_to_vec(reply, standard()).unwrap()))
        .unwrap();
    drop(referred);
    let output = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    println!("{err}");
    assert_eq!(output.status.code(), Some(4), "{err}");
    assert!(err.contains("Peers: decoded=5 queued=1"), "{err}");
    assert!(err.contains("L1 hash no quorum"), "{err}");
    assert_eq!(err.matches("TCP connected").count(), 2);
    assert!(output.stdout.is_empty());
    assert!(!dir.0.join("snapshot").exists());
    for socket in [&root, &rpc, &next, &next_rpc] {
        assert_eq!(
            socket.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn state_redials_after_short_read_and_decode_error_but_stops_at_peer_refusal() {
    let _port = STATE_PORT.lock().unwrap();
    let dir = Dir::new("state-redial");
    let listener = TcpListener::bind((IP, 4001)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut child = node(&dir, "Testnet").spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut stream = state_socket(&listener, &mut child, deadline);
    // Cut the header short, then supply a complete frame with an invalid tag.
    for bytes in [vec![0, 0, 0], frame(&[6])] {
        let start = Instant::now();
        stream.write_all(&bytes).unwrap();
        drop(stream);
        stream = state_socket(&listener, &mut child, deadline);
        let elapsed = start.elapsed();
        println!("state greeting redial after {elapsed:?}");
        assert!(elapsed >= Duration::from_secs(2));
    }
    let refusal = encode_to_vec(AbciStreamGreeting::Kind5, standard()).unwrap();
    stream.write_all(&frame(&refusal)).unwrap();
    drop(stream);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("node did not stop at the decoded refusal");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    println!("{err}");
    assert_eq!(output.status.code(), Some(4));
    assert!(err.contains("Rate limited by peer"), "{err}");
    assert_eq!(err.matches("state greeting exchange failed").count(), 2);
    assert!(output.stdout.is_empty());
    assert!(!dir.0.join("snapshot").exists());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn split_roots_receive_state_default_live_and_unauthenticated_replies_never_publish() {
    let _port = STATE_PORT.lock().unwrap();
    let dir = Dir::new("bootstrap-replies");
    let listener = TcpListener::bind((IP, 4001)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let blob = include_bytes!(
        "../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp"
    );
    let last = [4; 32];
    let first = compute_linked_l1_digest(blob, &last);
    let state = |hash| AbciStreamGreeting::Kind0 {
        blob: ByteVec(blob.to_vec()),
        height: 14,
        hash: Box::new(hash),
    };
    for (check_first, reply) in [
        AbciStreamGreeting::Kind3,
        AbciStreamGreeting::Kind2,
        AbciStreamGreeting::Kind4,
        AbciStreamGreeting::Kind5,
        state(GreetingHash::Signatures {
            first,
            left: vec![],
            right: vec![],
            last,
        }),
        state(GreetingHash::Maps {
            first,
            left: vec![],
            right: vec![],
            last,
        }),
    ]
    .into_iter()
    .flat_map(|reply| [(false, reply.clone()), (true, reply)])
    {
        let mut command = if check_first {
            fs::write(
                dir.0.join("node_metadata.json"),
                include_bytes!("../../../artifacts/node/115/node_metadata.json"),
            )
            .unwrap();
            let mut command = node(&dir, "Mainnet");
            command.args(["--gossip-release", "115", "--verify-first-batch"]);
            command
        } else {
            node(&dir, "Testnet")
        };
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut stream = state_socket(&listener, &mut child, deadline);
        let bytes = frame(&encode_to_vec(reply, standard()).unwrap());
        stream.write_all(&bytes[..3]).unwrap();
        stream.write_all(&bytes[3..]).unwrap();
        drop(stream);
        let res = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&res.stderr);
        println!("{err}");
        assert_eq!(res.status.code(), Some(4));
        assert!(err.contains("state request failed"), "{err}");
        assert!(!err.contains("TcpClient"), "{err}");
        assert!(res.stdout.is_empty());
        assert!(!dir.0.join("snapshot").exists());
    }
}
