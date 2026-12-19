#![cfg(unix)]

use std::{
    fs,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[test]
fn dry_run_uses_the_working_directory_override_before_restoring_state() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("hl-gossip-override-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    // run-validator first loads {HOME}/hl/hyperliquid_data/node_config.json (hl_node.rs:444).
    fs::create_dir_all(dir.join("hl/hyperliquid_data")).unwrap();
    fs::write(
        dir.join("hl/hyperliquid_data/node_config.json"),
        br#"{"key":"0x0000000000000000000000000000000000000000000000000000000000000001"}"#,
    )
    .unwrap();
    let data = dir.join("state");
    let path = dir.join("override_gossip_config.json");
    let run = |chain, command| {
        Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&dir)
            .env("HOME", &dir)
            .args([
                "--chain",
                chain,
                command,
                "--replica-cmds-style",
                "recent-actions",
                "--dry-run",
                "--data-dir",
            ])
            .arg(&data)
            .output()
            .unwrap()
    };
    fs::write(&path, b"truncated").unwrap();
    let bad = run("Testnet", "run-non-validator");
    assert_eq!(bad.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("gossip configuration failed"));
    assert!(String::from_utf8_lossy(&bad.stderr).contains(
        "Invalid config file (override_gossip_config.json): serde_json::from_str: override_gossip_config.json: "
    ));
    assert!(!data.exists());
    fs::write(&path, br#"{"root_node_ips":[{"Ip":"127.0.0.1"}],"try_new_peers":false,"chain":"Testnet","reserved_peer_ips":["127.0.0.2","127.0.0.2"]}"#).unwrap();
    let mismatch = run("Local", "run-non-validator");
    assert_eq!(mismatch.status.code(), Some(4));
    assert!(
        String::from_utf8_lossy(&mismatch.stderr)
            .contains("specifies chain Testnet, expected Local")
    );
    assert!(!data.exists());
    for command in ["run-non-validator", "run-validator"] {
        let found = run("Testnet", command);
        assert!(
            found.status.success(),
            "{}",
            String::from_utf8_lossy(&found.stderr)
        );
        let stdout = String::from_utf8(found.stdout).unwrap();
        assert!(stdout.contains("gossip override loaded: chain=Testnet roots=1 reserved=1"));
        assert!(stdout.contains("height=0 abci_root="));
    }
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let default = run("Testnet", "run-non-validator");
    assert!(default.status.success());
    assert!(
        !String::from_utf8_lossy(&default.stdout)
            .contains("gossip override loaded")
    );
    assert!(String::from_utf8_lossy(&default.stdout).contains("gossip built-in roots=2"));
    let missing = run("Mainnet", "run-non-validator");
    assert!(missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr)
        .contains("Missing config file: override_gossip_config.json"));
    // #115 0x5644c40: run-validator warns and keeps an empty watcher.
    let validator = run("Mainnet", "run-validator");
    assert!(validator.status.success());
    assert!(String::from_utf8_lossy(&validator.stderr).contains(
        "gossip WARN: using default gossip config: Missing config file: override_gossip_config.json"
    ));
    assert!(String::from_utf8_lossy(&validator.stdout)
        .contains("gossip override loaded: chain=Mainnet roots=0 reserved=0"));
    let builtin = run("Testnet", "run-validator");
    assert!(builtin.status.success());
    assert!(String::from_utf8_lossy(&builtin.stdout).contains("gossip built-in roots=2"));
    fs::remove_dir(&path).unwrap();
    fs::write(&path, b"truncated").unwrap();
    let corrupt = run("Testnet", "run-validator");
    let stderr = String::from_utf8_lossy(&corrupt.stderr);
    assert!(corrupt.status.success(), "{stderr}");
    let cause = "serde_json::from_str: override_gossip_config.json: ";
    for line in [
        format!("gossip ERROR: failed to load gossip config file at override_gossip_config.json: {cause}"),
        format!("gossip WARN: using default gossip config: Invalid config file (override_gossip_config.json): {cause}"),
        format!("gossip LOG: could not load file, using default value. Error: {cause}"),
    ] {
        assert!(stderr.contains(&line), "{line}\n{stderr}");
    }
    assert!(String::from_utf8_lossy(&corrupt.stdout)
        .contains("gossip override loaded: chain=Testnet roots=0 reserved=0"));
    // The loader's assert_eq! (gossip_config.rs:86:13) still stops the launch.
    fs::write(&path, br#"{"root_node_ips":[{"Ip":"127.0.0.1"}],"try_new_peers":false,"chain":"Testnet"}"#).unwrap();
    let mismatch = run("Mainnet", "run-validator");
    assert_eq!(mismatch.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("specifies chain Testnet, expected Mainnet"));
    fs::remove_dir_all(dir).unwrap();
}
