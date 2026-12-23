//! Mainnet has no built-in gossip roots, so a non-validator run without
//! `override_gossip_config.json` is a configuration error. Only Local,
//! which has no peer connection requirement, may continue without one.
use std::process::Command;

fn dry_run(chain: &str, dir: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .current_dir(dir)
        .args(["--chain", chain, "run-non-validator", "--dry-run"])
        .output()
        .unwrap()
}

#[test]
fn missing_override_is_an_error_on_mainnet_but_not_local() {
    let dir = std::env::temp_dir().join(format!(
        "hl-gossip-missing-override-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    assert!(!dir.join("override_gossip_config.json").exists());

    let mainnet = dry_run("Mainnet", &dir);
    assert_eq!(mainnet.status.code(), Some(4), "{mainnet:?}");
    let stderr = String::from_utf8_lossy(&mainnet.stderr);
    assert!(
        stderr.contains("gossip configuration failed"),
        "{stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&mainnet.stdout).contains("dry-run ok"),
        "{mainnet:?}"
    );

    let local = dry_run("Local", &dir);
    assert!(local.status.success(), "{local:?}");
    assert!(
        String::from_utf8_lossy(&local.stdout).contains("dry-run ok"),
        "{local:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
