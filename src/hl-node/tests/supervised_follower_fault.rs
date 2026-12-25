#![cfg(target_os = "linux")]
//! A long-lived thread of the offline node that ends takes the #115
//! thread_spawn_forever exit path (node115_base::supervision, 0x15d60b0 and
//! 0x15d63c0): a warning, a 20 s grace period, then exit status 1.
//!
//! Built only with `--features fault-injection` (see Cargo.toml). The feature
//! compiles a store double into hl-node whose next live-store reset fails, so
//! the follower's adopt of a synced checkpoint fails and its thread ends.
//! Normal builds and releases do not contain the double. Takes about 25 s.

use std::fs;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::http_server::http_get;

fn ip(node: u8) -> Ipv4Addr {
    let [_, _, high, low] = std::process::id().to_be_bytes();
    Ipv4Addr::new(127, high | 0x80, low, node)
}

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-supervised-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Merged stdout and stderr lines of a node.
struct Node {
    child: Child,
    lines: Receiver<String>,
}

impl Node {
    fn start(dir: &Dir, listen: Option<u8>, peers: &[u8], fault: bool) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
        command
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .env_remove("HL_NODE_FAULT")
            .args(["--chain", "Testnet", "run-non-validator"])
            .args(["--data-dir", "data", "--http-bind", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if fault {
            command.env("HL_NODE_FAULT", "reset-live-store");
        }
        if let Some(node) = listen {
            command.args(["--loopback-listen", &ip(node).to_string()]);
        }
        if !peers.is_empty() {
            let list: Vec<_> = peers.iter().map(|&node| ip(node).to_string()).collect();
            command.args(["--loopback-peers", &list.join(",")]);
        }
        let mut child = command.spawn().unwrap();
        let (send, lines) = channel();
        for stream in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn std::io::Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let send = send.clone();
            thread::spawn(move || {
                BufReader::new(stream).lines().map_while(Result::ok).try_for_each(|line| send.send(line))
            });
        }
        Self { child, lines }
    }

    fn wait_for(&self, text: &str) -> (String, Instant) {
        let mut seen = Vec::new();
        loop {
            let Ok(line) = self.lines.recv_timeout(Duration::from_secs(60)) else {
                panic!("{text:?} not printed; output:\n{}", seen.join("\n"));
            };
            if line.contains(text) {
                return (line, Instant::now());
            }
            seen.push(line);
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn an_ended_follower_warns_waits_twenty_seconds_and_exits_1() {
    let (seed, follower) = (Dir::new("seed"), Dir::new("follower"));
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &seed.0.join("data")).unwrap();
    for height in 1..=3 {
        engine
            .apply_block(NodeBlock {
                height,
                round: height,
                proposer_id: 0,
                tx_payload: vec![1],
                evm_kvs_writes: vec![(height.to_le_bytes().to_vec(), vec![1])],
            })
            .unwrap();
    }
    engine.persist_checkpoint().unwrap();
    let root = engine.abci_state_root_hex();
    drop(engine);
    let _seed = Node::start(&seed, Some(41), &[], false);

    let mut node = Node::start(&follower, None, &[41], true);
    let (ready, _) = node.wait_for("serving: bind=");
    let http = ready.split("bind=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
    let (error, _) = node.wait_for("error: cannot update the live store: ");
    assert!(error.contains("injected fault: live store reset"), "{error}");
    let (_, warned) = node.wait_for("WARN thread_spawn_forever crashing process name=node handle client blocks:");
    node.wait_for(r#"Ok("crashing because thread_spawn_forever ended")"#);
    // During the grace period the process still serves.
    assert_eq!(http_get(http, "/health").unwrap().status_code, 200);
    let status = node.child.wait().unwrap();
    let grace = warned.elapsed();
    assert_eq!(status.code(), Some(1));
    assert!(grace >= Duration::from_millis(19_500), "{grace:?}");
    assert!(grace < Duration::from_secs(40), "{grace:?}");

    // The synced checkpoint was stored before the adopt, so a restart without
    // the fault resumes from it.
    let restarted = Node::start(&follower, None, &[41], false);
    let (line, _) = restarted.wait_for("serving: bind=");
    assert!(line.contains(&format!("height=3 abci_root={root}")), "{line}");
}
