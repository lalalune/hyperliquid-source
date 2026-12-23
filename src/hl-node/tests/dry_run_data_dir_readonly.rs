//! `--dry-run --data-dir <dir>` only reports height/root, so it must not
//! (Local chain: Mainnet requires an override gossip config, see
//! gossip_missing_override_chain.rs)
//! create or mutate the data directory (open_or_restore creates the
//! checkpoint dir, recovers interrupted publishes, and resets the live
//! EVM store; inspect() is the read-only reader).
use std::process::Command;

#[test]
fn dry_run_with_data_dir_creates_nothing() {
    let dir = std::env::temp_dir().join(format!(
        "hl-dry-run-readonly-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!dir.exists());

    let out = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .args([
            "--chain",
            "Local",
            "run-non-validator",
            "--dry-run",
            "--data-dir",
        ])
        .arg(&dir)
        .output()
        .unwrap();

    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("dry-run ok"), "{stdout}");
    assert!(stdout.contains("height=0"), "{stdout}");
    // The old open_or_restore path created <dir>/checkpoint and the EVM
    // store here; a dry run leaves the path untouched.
    assert!(!dir.exists(), "dry run created {}", dir.display());
}
