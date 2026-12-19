#![cfg(unix)]
//! run-validator's gossip file load, #115 0x5644c40 -> 0x5644fd0 / 0x57d2200
//! (research/work-items/RE-012-i3927-validator-gossip-fallback).

use node_runtime::gossip_config::{GossipStartup, StartupReport};
use node_runtime::{Chain, NodeError, OVERRIDE_GOSSIP_CONFIG_FILENAME};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const EPOCH_STAMP: [u32; 3] = [0xf6401a, 0, 0];
const VALID: &[u8] = br#"{"root_node_ips":[{"Ip":"127.0.0.1"}],"try_new_peers":false,"chain":"Testnet","n_gossip_peers":12}"#;

fn directory(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "gossip115-validator-{tag}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    dir
}

fn now() -> node115_base::time::NaiveDateTime {
    node115_base::time::utc_now()
}

#[test]
fn missing_file_on_mainnet_and_local_warns_and_keeps_an_empty_watcher() {
    let dir = directory("missing");
    for chain in [Chain::Mainnet, Chain::Local] {
        let gossip = GossipStartup::for_validator(&dir, chain).unwrap();
        assert_eq!(
            gossip.reports,
            [StartupReport::Warn(
                "using default gossip config: Missing config file: override_gossip_config.json"
                    .into()
            )]
        );
        let GossipStartup::Override(watcher) = gossip.startup else {
            panic!("the fallback watches the override file")
        };
        // 0x57d2274..0x57d22a9: no roots and no root assertion.
        let current = watcher.current();
        assert_eq!(current.chain, chain);
        assert!(current.root_node_ips.is_empty());
        assert!(current.try_new_peers);
        assert!(!current.split_client_blocks);
        assert!(current.reserved_peer_ips.is_empty());
        assert_eq!(current.n_gossip_peers, None);
        assert_eq!(watcher.cached_stamp(), EPOCH_STAMP);
        assert!(watcher.last_load_error().is_none());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn testnet_and_sandbox_still_take_the_built_in_roots_without_reports() {
    let dir = directory("builtin");
    for (chain, roots) in [(Chain::Testnet, 2), (Chain::Sandbox, 1)] {
        let gossip = GossipStartup::for_validator(&dir, chain).unwrap();
        assert!(gossip.reports.is_empty());
        let GossipStartup::Fixed(inner) = gossip.startup else {
            panic!("0x5644fd0 selects the chain table before the wrapper's error arm")
        };
        assert_eq!(inner.root_node_ips.len(), roots);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_undecodable_file_reports_three_lines_and_is_reread_after_repair() {
    let dir = directory("corrupt");
    let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    fs::write(&path, b"truncated").unwrap();
    let gossip = GossipStartup::for_validator(&dir, Chain::Testnet).unwrap();
    let shown = path.display().to_string();
    let NodeError::InvalidConfigFln { err: cause, .. } =
        GossipStartup::resolve(&dir, Chain::Testnet, None).unwrap_err()
    else {
        panic!()
    };
    assert!(cause.starts_with(&format!("serde_json::from_str: {shown}: ")));
    assert_eq!(
        gossip.reports,
        [
            StartupReport::Error(format!(
                "failed to load gossip config file at {shown}: {cause}"
            )),
            StartupReport::Warn(format!(
                "using default gossip config: Invalid config file ({shown}): {cause}"
            )),
            StartupReport::Log(format!(
                "could not load file, using default value. Error: {cause}"
            )),
        ]
    );
    let GossipStartup::Override(mut watcher) = gossip.startup else {
        panic!()
    };
    assert!(watcher.current().root_node_ips.is_empty());
    assert_eq!(watcher.cached_stamp(), EPOCH_STAMP);
    assert!(matches!(
        watcher.last_load_error(),
        Some(NodeError::InvalidConfigFln { .. })
    ));
    // The epoch stamp lets the first poll take any repaired file.
    fs::write(&path, VALID).unwrap();
    assert!(watcher.poll_override_at(now()));
    assert_eq!(
        watcher.current().root_ips().collect::<Vec<_>>(),
        [Ipv4Addr::LOCALHOST]
    );
    assert_eq!(watcher.current().n_gossip_peers, Some(12));
    assert!(watcher.last_load_error().is_none());
    assert_ne!(watcher.cached_stamp(), EPOCH_STAMP);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_valid_file_is_loaded_without_reports() {
    let dir = directory("valid");
    fs::write(dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME), VALID).unwrap();
    let gossip = GossipStartup::for_validator(&dir, Chain::Testnet).unwrap();
    assert!(gossip.reports.is_empty());
    let GossipStartup::Override(watcher) = gossip.startup else {
        panic!()
    };
    assert_eq!(watcher.current().root_node_ips.len(), 1);
    assert_ne!(watcher.cached_stamp(), EPOCH_STAMP);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_loader_assertions_are_not_absorbed_by_the_fallback() {
    let dir = directory("assert");
    let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    // assert_eq! at gossip_config.rs:86:13.
    fs::write(&path, VALID).unwrap();
    let mismatch = GossipStartup::for_validator(&dir, Chain::Mainnet).unwrap_err();
    assert!(
        matches!(&mismatch, NodeError::Config(text) if text.contains("specifies chain Testnet, expected Mainnet"))
    );
    // assert! at gossip_config.rs:87:13.
    fs::write(
        &path,
        br#"{"root_node_ips":[],"try_new_peers":true,"chain":"Testnet"}"#,
    )
    .unwrap();
    let empty = GossipStartup::for_validator(&dir, Chain::Testnet).unwrap_err();
    assert_eq!(
        empty,
        NodeError::Config("assertion failed: !res.read().root_node_ips.is_empty()".into())
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_directory_at_the_override_path_is_not_loaded_twice() {
    let dir = directory("dir");
    fs::create_dir(dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME)).unwrap();
    let gossip = GossipStartup::for_validator(&dir, Chain::Mainnet).unwrap();
    // 0x5645036 and 0x57d2232 both ask for a regular file.
    assert_eq!(gossip.reports.len(), 1);
    let GossipStartup::Override(watcher) = gossip.startup else {
        panic!()
    };
    assert!(watcher.last_load_error().is_none());
    fs::remove_dir_all(dir).unwrap();
}
