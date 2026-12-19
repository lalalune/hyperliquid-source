#![cfg(unix)]
//! `run-validator` runs the validator-only block of the #115 startup pollers
//! before anything else: node_config.json (hl_node.rs:444), the wallet key
//! (hl_node.rs:446) and the Mainnet write-flag assertion (hl_node.rs:453).
//! Evidence: RE-012-i3927-poller-mode-partition, RE-012-i3927-validator-config-policy.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

const KEY: &str = "0x0000000000000000000000000000000000000000000000000000000000000001";

struct Home(PathBuf);

impl Home {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-validator-config-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    /// `{home}/hl` is created by the STATIC_CONFIG initializer when `{home}/cham` is absent.
    fn config_path(&self, cham: &str) -> PathBuf {
        self.0.join(cham).join("hyperliquid_data/node_config.json")
    }

    fn write(&self, text: &str) -> PathBuf {
        let path = self.config_path("hl");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }

    fn run(&self, chain: &str, mode: &str, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hl-node"))
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .args(["--chain", chain, mode, "--dry-run"])
            .args(extra)
            .output()
            .unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn panics_with(output: &Output, message: &str) {
    let text = stderr(output);
    assert_eq!(output.status.code(), Some(101), "{text}");
    assert!(text.contains(message), "{message}\n{text}");
    // Nothing after the block ran: no gossip report, no dry-run line.
    assert!(!text.contains("gossip "), "{text}");
    assert!(output.stdout.is_empty());
}

#[test]
fn a_missing_or_bad_node_config_stops_run_validator_only() {
    let home = Home::new("load");
    // A broken gossip override would be reported if the gossip load came first.
    fs::write(home.0.join("override_gossip_config.json"), b"truncated").unwrap();
    let missing = home.run("Testnet", "run-validator", &[]);
    panics_with(&missing, "failed to load node config: No such file or directory");
    // run-non-validator never reads node_config.json.
    let other = home.run("Testnet", "run-non-validator", &[]);
    assert_eq!(other.status.code(), Some(4), "{}", stderr(&other));
    assert!(!stderr(&other).contains("node config"));
    fs::remove_file(home.0.join("override_gossip_config.json")).unwrap();

    let path = home.config_path("hl");
    fs::create_dir_all(&path).unwrap();
    panics_with(
        &home.run("Testnet", "run-validator", &[]),
        &format!("failed to load node config: missing file: {}", path.display()),
    );
    fs::remove_dir(&path).unwrap();

    let cases = [
        ("{", "EOF while parsing an object"),
        (r#"{"sentry_ips":[]}"#, "missing field `key`"),
        (&format!(r#"{{"key":"{KEY}","key":"{KEY}"}}"#), "duplicate field `key`"),
        (&format!(r#"{{"key":"{KEY}","sentry_ips":["1.0.0.1","1.0.0.2","1.0.0.3"]}}"#), "SentryIps can only have at most 2 IPs"),
        (&format!(r#"{{"key":"0X{}"}}"#, &KEY[2..]), "invalid length 66"),
        (r#"{"key":"0x12"}"#, "invalid length 2"),
    ];
    for (text, cause) in cases {
        let path = home.write(text);
        panics_with(
            &home.run("Testnet", "run-validator", &[]),
            &format!("failed to load node config: serde_json::from_str: {}: {cause}", path.display()),
        );
    }
}

#[test]
fn the_config_key_is_the_validator_wallet() {
    let home = Home::new("key");
    home.write(r#"{"key":"0x0000000000000000000000000000000000000000000000000000000000000000"}"#);
    panics_with(&home.run("Testnet", "run-validator", &[]), "invalid validator wallet key: invalid key");
    // The secp256k1 group order is not a key either.
    home.write(r#"{"key":"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"}"#);
    panics_with(&home.run("Testnet", "run-validator", &[]), "invalid validator wallet key: invalid key");
    // A valid key, sentry addresses and an unknown field start the node.
    home.write(&format!(r#"{{"note":1,"key":"{}","sentry_ips":["10.0.0.1","10.0.0.2"]}}"#, &KEY[2..]));
    let ok = home.run("Testnet", "run-validator", &[]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("dry-run ok: chain=Testnet subcommand=run-validator"));
    // {home}/cham is preferred to {home}/hl when it exists.
    fs::create_dir(home.0.join("cham")).unwrap();
    panics_with(&home.run("Testnet", "run-validator", &[]), "failed to load node config: No such file or directory");
    let cham = home.config_path("cham");
    fs::create_dir_all(cham.parent().unwrap()).unwrap();
    fs::copy(home.config_path("hl"), &cham).unwrap();
    assert!(home.run("Testnet", "run-validator", &[]).status.success());
}

#[test]
fn mainnet_validators_outside_the_exemption_set_write_nothing() {
    let home = Home::new("mainnet");
    home.write(&format!(r#"{{"key":"{KEY}"}}"#));
    const ASSERTION: &str = "assertion failed: !write_trades && !write_fills && !write_raw_book_diffs &&\n            !write_order_statuses && !write_misc_events &&\n    write_user_clearinghouse_states.is_none()";
    let blocked: [&[&str]; 6] = [
        &["--write-trades"],
        &["--write-fills"],
        &["--write-raw-book-diffs"],
        &["--write-order-statuses"],
        &["--write-misc-events"],
        &["--write-user-clearinghouse-states="],
    ];
    for extra in blocked {
        panics_with(&home.run("Mainnet", "run-validator", extra), ASSERTION);
        // Other chains and run-non-validator do not test the flags.
        for chain in ["Testnet"] {
            let ok = home.run(chain, "run-validator", extra);
            assert!(ok.status.success(), "{chain} {extra:?}: {}", stderr(&ok));
        }
        let ok = home.run("Mainnet", "run-non-validator", extra);
        assert!(ok.status.success(), "{extra:?}: {}", stderr(&ok));
    }
    // The assertion names five writers; the other two and the readers pass.
    for extra in [
        &[][..],
        &["--write-hip3-oracle-updates"],
        &["--write-system-and-core-writer-actions"],
        &["--serve-info", "--batch-by-block"],
    ] {
        let ok = home.run("Mainnet", "run-validator", extra);
        assert!(ok.status.success(), "{extra:?}: {}", stderr(&ok));
        assert!(String::from_utf8_lossy(&ok.stdout).contains("dry-run ok: chain=Mainnet"));
    }
}
