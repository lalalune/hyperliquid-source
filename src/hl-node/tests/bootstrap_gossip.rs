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
        &["--discover-gossip"][..],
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

fn state_socket(listener: &TcpListener, child: &mut Child, deadline: Instant) -> TcpStream {
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "node stopped before state greeting"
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
    assert_eq!(
        read_frame(&mut stream),
        frame(&greeting(true, BroadcastGroup::Default))
    );
    stream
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
