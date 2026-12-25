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
    net::{Ipv4Addr, TcpListener},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
const IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 81);
#[cfg(not(target_os = "linux"))]
const IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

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

#[test]
fn split_roots_receive_state_default_live_and_unauthenticated_replies_never_publish() {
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
    for reply in [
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
    ] {
        let mut child = node(&dir, "Testnet").spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    assert!(child.try_wait().unwrap().is_none());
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
