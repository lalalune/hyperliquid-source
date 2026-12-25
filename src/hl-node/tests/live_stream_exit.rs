#![cfg(target_os = "linux")]
//! A non-validator ends like #115 when its live stream breaks a rule, and when a
//! block of the stream cannot be applied: the panic text, the warnings of the
//! watchers, 20 s, then exit status 1 (RE-012-i11360-live-stream-exit and
//! RE-012-i11360-apply-worker-exit). Takes about 25 s.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use net_utils::FramedTcpStream;
use net_utils::gossip::BroadcastGroup;
use node115_client_block_success::{Client, Parent};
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

/// Start `node`, answer its stream as `peer`, and send these blocks.
fn after_blocks(dir: &Dir, node: u8, peer: u8, clients: &[Client]) -> (Running, ChildStderr) {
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
    let errors = running.0.stderr.take().unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    assert_eq!(
        read_frame(&mut stream),
        frame(&greeting(false, BroadcastGroup::Default))
    );
    stream.write_all(&frame(&[3])).unwrap();
    let mut stream = FramedTcpStream::new(stream, 1 << 20, 1 << 20).unwrap();
    for Client { block, attachments } in clients {
        let body = encode_replay_block(block, Some(attachments)).unwrap();
        stream.send_bytes(&body, None, None).unwrap();
    }
    // The stream must not be what ends the node.
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(40));
        drop(stream);
    });
    (running, errors)
}

/// Two blocks, the first with these transactions, and a commit proof.
fn blocks(transactions: &[&[u8]]) -> Vec<Client> {
    let cluster = cluster();
    let first = transactions.iter().map(|bytes| bytes.to_vec()).collect();
    let signers = &[0, 1, 2, 3];
    cluster
        .build_qc_chain(cluster.genesis_qc(), vec![first, vec![]], signers)
        .0
}

/// One block with these changes to the fields of its parent.
fn changed(change: fn(&mut [u64; 5])) -> Vec<Client> {
    let mut clients = blocks(&[]);
    clients.truncate(1);
    let Parent::QuorumCertificate(parent) = &mut clients[0].block.header.parent else {
        panic!()
    };
    change(&mut parent.fields);
    clients
}

/// The panic text, and the report of `0x15ec6e0` on the task that panicked,
/// without the task number. Lines of other threads may come between the two.
fn task_panicked(text: &str) -> [String; 2] {
    let name = "nv_stream_forward_client_blocks";
    let report = format!(
        "crashing process because tokio_spawn_forever ended, name={name} err=tokio_spawn_forever error task # panicked with message {text:?}"
    );
    [
        format!("live stream panicked: {text}"),
        format!("WARN tokio_spawn_forever crashing process name={name}:\nOk({report:?})"),
    ]
}

/// The report of `0x15ec360` on the thread that applies blocks.
fn thread_ended(error: &str) -> String {
    let report = format!("crashing because thread_spawn_forever ended{error}");
    format!("WARN thread_spawn_forever crashing process name=node handle client blocks:\nOk({report:?})")
}

/// The task number depends on what else the runtime started.
fn without_task_number(line: String) -> String {
    let Some((before, after)) = line.split_once(" error task ") else {
        return line;
    };
    let after = after.trim_start_matches(|c: char| c.is_ascii_digit());
    format!("{before} error task #{after}")
}

#[test]
fn a_broken_stream_or_a_block_that_cannot_be_applied_ends_the_process() {
    let cluster = cluster();
    let refused = "cannot apply a block of the live stream: engine execution failed: block refused: truncated action payload";
    let cases = [
        (
            "fork",
            changed(|fields| fields[1] += 7),
            task_panicked("assertion `left == right` failed\n  left: Hardfork { version: 1, round: 7 }\n right: Hardfork { version: 1, round: 0 }"),
            thread_ended(""),
        ),
        (
            "gap",
            changed(|fields| fields[2] = 30_002),
            task_panicked("too many blocks to request"),
            thread_ended(""),
        ),
        (
            "refused",
            blocks(&[b"HLNACT01"]),
            // The stream itself goes on.
            [refused.into(), String::new()],
            thread_ended(&format!(" with error, err={refused}")),
        ),
    ];
    let nodes: Vec<_> = cases
        .into_iter()
        .zip([41, 43, 45])
        .map(|((label, clients, stream, thread_end), node)| {
            let dir = genesis(label, &cluster);
            let (running, errors) = after_blocks(&dir, node, node + 1, &clients);
            (label, dir, running, thread::spawn(move || watch(errors)), [stream, [thread_end, String::new()]].concat())
        })
        .collect();
    for (label, _dir, mut running, watcher, expected) in nodes {
        let (lines, passed) = watcher.join().unwrap();
        assert_eq!(running.0.wait().unwrap().code(), Some(1), "{label}: {lines}");
        // The rest of the node goes on for 20 s after the first warning.
        assert!((19.0..25.0).contains(&passed), "{label}: {passed}");
        for part in expected {
            assert!(lines.contains(&part), "{label}: no\n{part}\nin\n{lines}");
        }
    }
}

/// All error lines, and the time from the first warning to the end.
fn watch(errors: ChildStderr) -> (String, f64) {
    let (mut lines, mut warned) = (Vec::new(), None);
    for line in BufReader::new(errors).lines().map_while(Result::ok) {
        if line.starts_with("WARN") {
            warned.get_or_insert_with(Instant::now);
        }
        lines.push(without_task_number(line));
    }
    (lines.join("\n"), warned.map_or(0.0, |at| at.elapsed().as_secs_f64()))
}
