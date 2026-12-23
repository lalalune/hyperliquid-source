#![cfg(target_os = "linux")]
//! A non-validator whose live stream breaks one of two rules ends like #115:
//! the panic text, the watcher's warning, 20 s, then exit status 1
//! (RE-012-i11360-live-stream-exit). Takes about 25 s.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use net_utils::FramedTcpStream;
use net_utils::gossip::BroadcastGroup;
use node115_client_block_success::Parent;
use node115_replay_wire_encoder::encode_replay_block;

mod node_processes;
use node_processes::{Dir, cluster, frame, genesis, greeting, ip, read_frame};

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start `node`, answer its stream as `peer`, and send one block with these
/// changes to the fields of its parent. Gives the node's error lines.
fn after_block(
    dir: &Dir,
    node: u8,
    peer: u8,
    change: fn(&mut [u64; 5]),
) -> (Running, impl Iterator<Item = String>) {
    let listener = TcpListener::bind((ip(peer), 4001)).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    command
        .current_dir(&dir.0)
        .env("HOME", &dir.0)
        .args([
            "--chain",
            "Testnet",
            "run-non-validator",
            "--data-dir",
            "data",
            "--http-bind",
            "127.0.0.1:0",
        ])
        .args([
            "--loopback-listen",
            &ip(node).to_string(),
            "--loopback-peers",
            &ip(peer).to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut running = Running(command.spawn().unwrap());
    let lines = BufReader::new(running.0.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok);
    let (mut stream, _) = listener.accept().unwrap();
    assert_eq!(
        read_frame(&mut stream),
        frame(&greeting(false, BroadcastGroup::Default))
    );
    stream.write_all(&frame(&[3])).unwrap();

    let cluster = cluster();
    let genesis = cluster.genesis_qc();
    let (mut clients, _) = cluster.build_qc_chain(genesis, vec![vec![]], &[0, 1, 2, 3]);
    let block = &mut clients[0].block;
    let Parent::QuorumCertificate(parent) = &mut block.header.parent else {
        panic!()
    };
    change(&mut parent.fields);
    let body = encode_replay_block(block, Some(&[])).unwrap();
    let mut stream = FramedTcpStream::new(stream, 1 << 20, 1 << 20).unwrap();
    stream.send_bytes(&body, None, None).unwrap();
    // The stream must not be what ends the node.
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(40));
        drop(stream);
    });
    (running, lines)
}

#[test]
fn a_wrong_hard_fork_or_a_gap_over_30_000_rounds_ends_the_process() {
    let cluster = cluster();
    let dirs = [genesis("fork", &cluster), genesis("gap", &cluster)];
    let nodes = [
        (
            after_block(&dirs[0], 41, 42, |fields| fields[1] += 7),
            "live stream panicked: assertion `left == right` failed\n  left: Hardfork { version: 1, round: 7 }\n right: Hardfork { version: 1, round: 0 }",
        ),
        (
            after_block(&dirs[1], 43, 44, |fields| fields[2] = 30_002),
            "live stream panicked: too many blocks to request",
        ),
    ];
    let warning = "WARN tokio_spawn_forever crashing process name=nv_stream_forward_client_blocks:\nErr(RecvError(()))";
    for ((mut running, mut lines), text) in nodes {
        let expected = format!("{text}\n{warning}");
        let mut expected = expected.lines();
        let first = expected.next().unwrap();
        let mut seen = Vec::new();
        loop {
            let line = lines
                .next()
                .unwrap_or_else(|| panic!("{first:?} not printed: {seen:#?}"));
            if line == first {
                break;
            }
            seen.push(line);
        }
        for line in expected {
            assert_eq!(lines.next().as_deref(), Some(line));
        }
        let warned = Instant::now();
        assert_eq!(
            running.0.try_wait().unwrap(),
            None,
            "the node goes on for 20 s"
        );
        let status = running.0.wait().unwrap();
        assert_eq!(status.code(), Some(1));
        if text.contains("Hardfork") {
            let passed = warned.elapsed().as_secs_f64();
            assert!((19.0..25.0).contains(&passed), "{passed}");
        }
    }
}
