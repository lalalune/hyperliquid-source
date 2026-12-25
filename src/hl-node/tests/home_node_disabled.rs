#![cfg(target_os = "linux")]
//! A node whose IP or validator is disabled ends as #115 does: the panic of
//! `node_disabler`, the warning of `tokio_spawn_forever`, 20 s in which the node
//! still serves, and exit status 1. RE-012-i3927-node-disabler-votes.
//! Takes about 21 s.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread;
use std::time::{Duration, Instant};

use hl_node::http_server::http_get;
use node115_staking::delegation::ActiveValidatorStake;
use node115_staking::jailing::JailingTime;
use node115_staking::snapshot::history::HistoryRows;
use node115_staking::snapshot::membership::StakeRow;
use node115_staking::validator_lifecycle::{RegisteredValidator, ValidatorProfileInput};

mod node_processes;
use node_processes::{Dir, OWNERS, ip};

/// Key 1 and its address.
const KEY: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";
const WALLET: [u8; 20] = *b"\x7e\x5f\x45\x52\x09\x1a\x69\x12\x5d\x5d\xfc\xb7\xb8\xc2\x65\x90\x29\x39\x5b\xdf";
const VALIDATOR: [u8; 20] = [0x77; 20];
const WARNING: &str = "WARN tokio_spawn_forever crashing process name=node_disabler:";

/// `hl-node` with the lines of both outputs.
struct Running {
    child: Child,
    lines: Receiver<String>,
    http: SocketAddr,
}

impl Running {
    fn start(dir: &Dir, mode: &str, node: u8) -> Self {
        let listen = ip(node).to_string();
        Self::start_on(dir, mode, &["--http-bind", "127.0.0.1:0", "--loopback-listen", &listen])
    }

    fn start_on(dir: &Dir, mode: &str, addresses: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hl-node"));
        command
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(["--chain", "Testnet", mode, "--data-dir", "data"])
            .args(addresses)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let (send, lines) = channel();
        // Stderr first: the check may fail before the node is ready.
        let out: [Box<dyn Read + Send>; 2] =
            [Box::new(child.stderr.take().unwrap()), Box::new(child.stdout.take().unwrap())];
        let ready = out.map(|stream| {
            let send = send.clone();
            let (http, ready) = channel();
            thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    if let Some(rest) = line.split("serving: bind=").nth(1) {
                        let _ = http.send(rest.split(' ').next().unwrap().parse().unwrap());
                    }
                    let _ = send.send(line);
                }
            });
            ready
        });
        let http = ready[1].recv_timeout(Duration::from_secs(60)).expect("the node serves");
        Self { child, lines, http }
    }

    fn until(&self, text: &str) -> String {
        let mut seen = Vec::new();
        loop {
            let Ok(line) = self.lines.recv_timeout(Duration::from_secs(60)) else {
                panic!("{text:?} not printed; output:\n{}", seen.join("\n"));
            };
            if line.contains(text) {
                return line;
            }
            seen.push(line);
        }
    }

    fn healthy(&self) -> bool {
        http_get(self.http, "/health").unwrap().status_code == 200
    }

    /// The check panics with `cause`, and the process ends 20 s after the warning.
    fn ends(mut self, cause: &str) {
        let message = format!("CONFIGURATION ERROR Home node is disabled: {cause}");
        self.until(&message);
        self.until(WARNING);
        let warned = Instant::now();
        let report = self.until("Ok(");
        assert!(report.starts_with(r#"Ok("crashing process because tokio_spawn_forever ended, name=node_disabler err="#));
        assert!(report.contains(&message), "{report}");
        assert!(self.healthy());
        assert_eq!(self.child.wait().unwrap().code(), Some(1));
        let grace = warned.elapsed().as_secs_f64();
        assert!((19.5..30.0).contains(&grace), "{grace}");
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A state in which `WALLET` signs for `validator`.
fn state(label: &str, validator: [u8; 20], disabled: &[[u8; 20]], ips: &[u8]) -> Dir {
    let dir = Dir::new(label);
    let mut engine = dir.open();
    let at = JailingTime::new(739_000, 0, 0);
    let profile = ValidatorProfileInput {
        node_ip: [192, 0, 2, 1],
        name: "test".into(),
        description: String::new(),
        commission_bps: 0,
        disable_delegations: false,
        signer: WALLET,
    };
    let row = RegisteredValidator { profile, registered_at: at, last_signer_or_ip_change: at, total_delegated: 0 };
    engine.validators_mut().validators.insert(validator, row);
    let stake = ActiveValidatorStake { epoch_min_stake: 7, current_stake: 9 };
    let row = StakeRow { limit: None, active: [(validator, stake)].into() };
    engine.epochs_mut().history.rows = HistoryRows::Ring([(0, row)].into());
    let mut sets = engine.disabled_nodes_mut();
    sets.validators = disabled.iter().copied().collect();
    sets.ips = ips.iter().map(|&node| ip(node)).collect();
    drop(sets);
    engine.persist_checkpoint().unwrap();
    let config = dir.0.join("hl/hyperliquid_data/node_config.json");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(config, format!(r#"{{"key":"{KEY}"}}"#)).unwrap();
    dir
}

fn wallet() -> String {
    let hex: String = WALLET.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("0x{hex}")
}

#[test]
fn a_disabled_ip_ends_the_node() {
    let dir = state("disabled-ip", VALIDATOR, &[], &[81]);
    Running::start(&dir, "run-non-validator", 81).ends(&ip(81).to_string());
}

#[test]
fn a_disabled_validator_ends_the_node_that_signs_for_it() {
    let dir = state("disabled-key", VALIDATOR, &[VALIDATOR], &[]);
    Running::start(&dir, "run-validator", 82).ends(&wallet());
}

/// A node without an IPv4 address still signs for its validator.
#[test]
fn a_disabled_validator_ends_a_node_that_serves_on_ipv6_only() {
    let dir = state("disabled-ipv6", VALIDATOR, &[VALIDATOR], &[]);
    Running::start_on(&dir, "run-validator", &["--http-bind", "[::1]:0"]).ends(&wallet());
}

/// The set names validators, and a node that is no validator has no signer.
#[test]
fn other_nodes_go_on() {
    let nodes = [
        // The signer in place of its validator, and another address.
        ("disabled-signer", VALIDATOR, &[WALLET, [0x78; 20]][..], &[90][..], "run-validator", 83),
        ("disabled-no-signer", VALIDATOR, &[VALIDATOR], &[], "run-non-validator", 84),
        // The signer of one of the four validators of the chain is never checked.
        ("disabled-exempt", OWNERS[2], &[OWNERS[2]], &[85], "run-validator", 85),
    ]
    .map(|(label, validator, disabled, ips, mode, node)| {
        let dir = state(label, validator, disabled, ips);
        let running = Running::start(&dir, mode, node);
        (dir, running)
    });
    // Past the second check.
    thread::sleep(Duration::from_secs(12));
    for (_dir, mut node) in nodes {
        assert!(node.healthy());
        assert_eq!(node.child.try_wait().unwrap(), None);
        let lines: Vec<_> = node.lines.try_iter().collect();
        assert!(!lines.iter().any(|line| line.contains("CONFIGURATION") || line.contains(WARNING)), "{lines:?}");
    }
}

/// `run-validator` ends before it listens if its wallet signs for no validator
/// or for one without stake (`0x24b7920`), with the status of a panic in main.
/// The other mode has no wallet.
#[test]
fn a_wallet_without_a_validator_that_has_stake_does_not_start() {
    let not_validator = "running with wallet that is not a validator, address=";
    for (label, signs, cause) in
        [("wallet-unknown", false, not_validator), ("wallet-no-stake", true, "validator is not in node_ips: ")]
    {
        let dir = state(label, VALIDATOR, &[], &[]);
        let mut engine = dir.open();
        if signs {
            engine.epochs_mut().history.rows = HistoryRows::Ring(Default::default());
        } else {
            engine.validators_mut().validators.clear();
        }
        engine.persist_checkpoint().unwrap();
        drop(engine);
        let node = Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir.0)
            .env("HOME", &dir.0)
            .args(["--chain", "Testnet", "run-validator", "--data-dir", "data", "--http-bind", "127.0.0.1:0"])
            .output()
            .unwrap();
        let (out, err) = (String::from_utf8_lossy(&node.stdout), String::from_utf8_lossy(&node.stderr));
        assert_eq!(node.status.code(), Some(101), "{err}");
        assert!(!out.contains("serving"), "{out}");
        assert!(err.contains(&format!("CONFIGURATION ERROR: {cause}{}\n", wallet())), "{err}");
        assert_eq!(err.contains("WARN could not get public ip, not validating"), signs, "{err}");
        assert!(Running::start_on(&dir, "run-non-validator", &["--http-bind", "127.0.0.1:0"]).healthy());
    }
}
