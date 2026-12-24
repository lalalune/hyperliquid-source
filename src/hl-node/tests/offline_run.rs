#![cfg(unix)]
//! Drive the compiled binary as a long-running offline node.

use std::cell::RefCell;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::Duration;

use global_constants::ChainName;
use hl_node::engine::{NodeBlock, NodeEngine};
use hl_node::http_server::{http_get, http_post};

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-offline-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn state(&self) -> PathBuf {
        self.0.join("data")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
    command.current_dir(dir).env("HOME", dir).args(["--chain", "Testnet"]).args(args);
    command
}

/// Merged output of a running node. Dropping it sends SIGKILL.
struct Running {
    child: Child,
    lines: Receiver<String>,
    /// Lines passed over so far. The two streams have no common order.
    skipped: RefCell<Vec<String>>,
}

impl Running {
    fn start(dir: &Dir) -> Self {
        let mut child = command(
            &dir.0,
            &["run-non-validator", "--serve-info", "--serve-evm-rpc",
              "--data-dir", "data", "--http-bind", "127.0.0.1:0"],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let (send, lines) = channel();
        let out = BufReader::new(child.stdout.take().unwrap()).lines();
        let err = BufReader::new(child.stderr.take().unwrap()).lines();
        let errors = send.clone();
        thread::spawn(move || out.map_while(Result::ok).try_for_each(|line| send.send(line)));
        thread::spawn(move || err.map_while(Result::ok).try_for_each(|line| errors.send(line)));
        Self { child, lines, skipped: RefCell::default() }
    }

    fn wait_for(&self, text: &str) -> String {
        let mut skipped = self.skipped.borrow_mut();
        if let Some(at) = skipped.iter().position(|line| line.contains(text)) {
            return skipped.remove(at);
        }
        loop {
            let line = self.lines.recv_timeout(Duration::from_secs(30)).expect(text);
            if line.contains(text) {
                return line;
            }
            skipped.push(line);
        }
    }

    fn address(&self) -> SocketAddr {
        let line = self.wait_for("serving: bind=");
        line.split("bind=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn killed_node_serves_the_same_checkpoint_after_restart() {
    let dir = Dir::new("restart");
    let root = {
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.state()).unwrap();
        for height in 1..=3 {
            engine
                .apply_block(NodeBlock {
                    height,
                    round: height,
                    proposer_id: 0,
                    tx_payload: vec![1],
                    evm_kvs_writes: Vec::new(),
                })
                .unwrap();
        }
        engine.persist_checkpoint().unwrap();
        engine.abci_state_root_hex()
    };
    for _ in 0..3 {
        let node = Running::start(&dir);
        let addr = node.address();
        let body = http_get(addr, "/health").unwrap().body;
        assert!(body.contains("\"height\":3") && body.contains(&root), "{body}");
        // The EVM has its own numbers and no block yet.
        let reply = http_post(addr, "/evm", r#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber"}"#).unwrap();
        assert_eq!(reply.body, r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#);

        // Inspection reads the checkpoint of a running node.
        let seen = command(&dir.0, &["check-reachability", "data"]).output().unwrap();
        assert!(seen.status.success() && String::from_utf8_lossy(&seen.stdout).contains(&root));

        // The data directory admits one node at a time.
        let second = command(
            &dir.0,
            &["run-non-validator", "--data-dir", "data", "--http-bind", "127.0.0.1:0"],
        )
        .output()
        .unwrap();
        assert_eq!(second.status.code(), Some(4));
        assert!(String::from_utf8_lossy(&second.stderr).contains("in use by another hl-node"));
    }
}

#[test]
fn running_node_follows_the_gossip_override() {
    let dir = Dir::new("gossip");
    let path = dir.0.join("override_gossip_config.json");
    let config = |roots: &str| {
        format!(
            r#"{{"root_node_ips":[{roots}],"try_new_peers":false,"chain":"Testnet","reserved_peer_ips":[]}}"#
        )
    };
    fs::write(&path, config(r#"{"Ip":"127.0.0.1"}"#)).unwrap();
    let node = Running::start(&dir);
    node.wait_for("gossip override loaded: chain=Testnet roots=1");
    let addr = node.address();
    // Modification times are compared in whole seconds.
    thread::sleep(Duration::from_millis(1100));
    fs::write(&path, b"truncated").unwrap();
    node.wait_for("gossip override rejected, previous configuration kept");
    assert_eq!(http_get(addr, "/health").unwrap().status_code, 200);
    thread::sleep(Duration::from_millis(1100));
    fs::write(&path, config(r#"{"Ip":"127.0.0.1"},{"Ip":"127.0.0.2"}"#)).unwrap();
    node.wait_for("gossip override reloaded: chain=Testnet roots=2");
}

#[test]
fn live_and_incomplete_invocations_are_refused() {
    let dir = Dir::new("refused");
    // run-validator first loads {HOME}/hl/hyperliquid_data/node_config.json (hl_node.rs:444).
    fs::create_dir_all(dir.0.join("hl/hyperliquid_data")).unwrap();
    fs::write(
        dir.0.join("hl/hyperliquid_data/node_config.json"),
        br#"{"key":"0x0000000000000000000000000000000000000000000000000000000000000001"}"#,
    )
    .unwrap();
    for (args, code, message) in [
        (&["run-non-validator", "--data-dir", "data"][..], 4, "non-validator startup failed"),
        (&["run-validator", "--data-dir", "data"], 3, "live peer networking is disabled"),
        (&["run-non-validator", "--data-dir", "data", "--http-bind", "x"], 2, "invalid --http-bind"),
        (&["run-non-validator", "--data-dir", "data", "--http-bind", "127.0.0.1:0", "--loopback-peers", "127.0.0.1,10.0.0.1"], 2, "not an IPv4 loopback address"),
        (&["run-non-validator", "--data-dir", "data", "--http-bind", "127.0.0.1:0", "--loopback-listen", "0.0.0.0"], 2, "not an IPv4 loopback address"),
    ] {
        let output = command(&dir.0, args).output().unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains(message), "{args:?}");
        assert!(!dir.state().exists());
    }
}
