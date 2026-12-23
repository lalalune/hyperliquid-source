//! A missing state input, or a state file where a local data directory is
//! read, must not be reported as a fabricated genesis state.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

fn run(dir: &PathBuf, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(dir)
        .args(["--chain", "Testnet"])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn missing_or_file_state_inputs_are_refused_not_genesis() {
    let dir = std::env::temp_dir().join(format!("hl-missing-state-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("state.rmp"), b"not a data directory").unwrap();
    fs::create_dir(dir.join("empty")).unwrap();

    // check-reachability: a missing path is not a reachable height-0 node.
    let out = run(&dir, &["check-reachability", "no-such-state"]);
    assert_eq!(out.status.code(), Some(4), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("no-such-state"));

    // translate-abci-state / compute-l4-snapshots: neither a missing input
    // nor a state file may produce an output file from a genesis engine.
    for input in ["no-such-state", "state.rmp"] {
        for sub in ["translate-abci-state", "compute-l4-snapshots"] {
            let out = run(&dir, &[sub, input, "out.json"]);
            assert_eq!(out.status.code(), Some(4), "{sub} {input}: {out:?}");
            assert!(out.stdout.is_empty(), "{sub} {input}: {out:?}");
            assert!(!dir.join("out.json").exists(), "{sub} {input} wrote output");
        }
    }

    // Controls: an existing (empty) data directory still inspects as genesis.
    let out = run(&dir, &["check-reachability", "empty"]);
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("height=0"));
    let out = run(&dir, &["translate-abci-state", "empty", "out.json"]);
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("out.json").is_file());

    let _ = fs::remove_dir_all(&dir);
}
