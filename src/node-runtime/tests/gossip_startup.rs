#![cfg(unix)]

use node_runtime::gossip_config::{GossipConfigFile, GossipStartup};
use node_runtime::{Chain, NodeError, OVERRIDE_GOSSIP_CONFIG_FILENAME};
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn directory() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("gossip115-startup-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn run_rejects_local_before_resolving_even_explicit_roots() {
    let dir = directory();
    let roots = vec![std::net::Ipv4Addr::LOCALHOST];
    assert!(GossipStartup::resolve(&dir, Chain::Local, Some(roots.clone())).is_ok());
    for explicit in [None, Some(vec![]), Some(roots)] {
        let error = std::panic::catch_unwind(|| {
            GossipStartup::for_non_validator(&dir, Chain::Local, explicit)
        })
        .unwrap_err();
        assert_eq!(error.downcast_ref::<&str>(), Some(&"unsupported chain"));
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn chain_table_selects_missing_or_little_endian_root_words() {
    let dir = directory();
    let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    for chain in [Chain::Local, Chain::Mainnet] {
        assert_eq!(
            GossipStartup::resolve(&dir, chain, None).unwrap_err(),
            NodeError::MissingConfigFln("override_gossip_config.json".into())
        );
    }
    fs::create_dir(&path).unwrap();
    for (chain, octets) in [
        (Chain::Sandbox, vec![[54, 95, 235, 126]]),
        (
            Chain::Testnet,
            vec![[13, 231, 133, 202], [54, 249, 160, 165]],
        ),
    ] {
        let GossipStartup::Fixed(inner) = GossipStartup::resolve(&dir, chain, None).unwrap() else {
            panic!()
        };
        assert_eq!(inner.chain, chain);
        assert_eq!(
            inner.root_ips().collect::<Vec<_>>(),
            octets.into_iter().map(Ipv4Addr::from).collect::<Vec<_>>()
        );
        assert_eq!(inner.n_gossip_peers, None);
        assert!(inner.try_new_peers);
        assert!(inner.reserved_peer_ips.is_empty());
        assert!(!inner.split_client_blocks);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn explicit_roots_precede_even_a_broken_override_and_empty_is_distinct_from_absent() {
    let dir = directory();
    let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    fs::write(&path, b"{").unwrap();
    let roots = vec![Ipv4Addr::LOCALHOST; 2];
    let GossipStartup::Fixed(inner) =
        GossipStartup::for_non_validator(&dir, Chain::Mainnet, Some(roots.clone()))
    else {
        panic!()
    };
    assert_eq!(inner.root_ips().collect::<Vec<_>>(), roots);
    let err = GossipStartup::resolve(&dir, Chain::Testnet, Some(vec![])).unwrap_err();
    assert!(matches!(err, NodeError::Config(s) if s.contains("root_node_ips.is_empty()")));
    let err = GossipStartup::resolve(&dir, Chain::Testnet, None).unwrap_err();
    let expected = format!(
        "Invalid config file ({}): serde_json::from_str: {}: ",
        path.display(),
        path.display()
    );
    assert!(err.to_string().starts_with(&expected), "{err}");
    fs::write(&path, [0xff]).unwrap();
    assert!(
        GossipStartup::resolve(&dir, Chain::Testnet, None)
            .unwrap_err()
            .to_string()
            .contains("read_to_string: ")
    );
    let other = dir.join("config.RMP");
    fs::write(&other, [0xc1]).unwrap();
    assert!(
        GossipConfigFile::read(&other)
            .unwrap_err()
            .to_string()
            .contains("rmp_from_slice: ")
    );

    fs::write(
        &path,
        br#"{"root_node_ips":[{"Ip":"127.0.0.1"}],"try_new_peers":false,"chain":"Mainnet"}"#,
    )
    .unwrap();
    assert!(GossipStartup::resolve(&dir, Chain::Testnet, None).is_err());
    let GossipStartup::Override(file) = GossipStartup::resolve(&dir, Chain::Mainnet, None).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        file.current().root_ips().collect::<Vec<_>>(),
        [Ipv4Addr::LOCALHOST]
    );
    assert!(!file.current().try_new_peers);
    assert_ne!(file.cached_stamp(), [0; 3]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn selected_override_timestamp_errors_precede_json_and_chain_defaults() {
    use std::time::Duration;

    let dir = directory();
    let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    fs::write(&path, b"{").unwrap();
    let file = fs::File::open(&path).unwrap();
    let resolve = |stamp| {
        file.set_modified(stamp).unwrap();
        assert_eq!(file.metadata().unwrap().modified().unwrap(), stamp);
        GossipStartup::resolve(&dir, Chain::Testnet, None).unwrap_err()
    };
    let errors = [
        resolve(UNIX_EPOCH - Duration::from_nanos(1)),
        resolve(UNIX_EPOCH + Duration::from_secs(1 << 32)),
    ];
    // The same malformed JSON reaches the decoder at both accepted endpoints.
    for seconds in [0, u64::from(u32::MAX)] {
        let error = resolve(UNIX_EPOCH + Duration::from_secs(seconds));
        assert!(matches!(error, NodeError::InvalidConfigFln { err, .. }
            if err.starts_with("serde_json::from_str: ")));
    }
    fs::remove_dir_all(dir).unwrap();

    // #115 Display slices at 0x94a328 and 0x478ea4, respectively.
    assert_eq!(
        errors,
        [
            "second time provided was later than self",
            "out of range integral type conversion attempted",
        ]
        .map(|detail| NodeError::InvalidConfigFln {
            fln: path.display().to_string(),
            err: detail.into(),
        })
    );
}

#[test]
fn non_validator_startup_uses_the_fatal_error_adapter() {
    let dir = directory();
    let result =
        std::panic::catch_unwind(|| GossipStartup::for_non_validator(&dir, Chain::Mainnet, None));
    fs::remove_dir_all(dir).unwrap();
    let message = result.unwrap_err().downcast::<String>().unwrap();
    assert_eq!(
        *message,
        "error loading gossip config for non-validator: Missing config file: override_gossip_config.json"
    );
    assert_eq!(
        NodeError::GossipRpc("failure".into()).to_string(),
        "Gossip RPC error: failure"
    );
}

#[test]
fn owned_runtime_errors_render_the_native_string_fields() {
    // Outer entries 0, 1, 16..19 at 0x92882c share the String formatter.
    for detail in ["", "disk: {δ}\n"] {
        let cases = [
            (NodeError::Gossip(detail.into()), "Gossip error: "),
            (NodeError::GossipRpc(detail.into()), "Gossip RPC error: "),
            (NodeError::EvmKvsRead(detail.into()), "Evm Kvs read error: "),
            (
                NodeError::EvmKvsWrite(detail.into()),
                "Evm Kvs write error: ",
            ),
            (
                NodeError::MissingConfigFln(detail.into()),
                "Missing config file: ",
            ),
        ];
        for (error, prefix) in cases {
            assert_eq!(error.to_string(), format!("{prefix}{detail}"));
        }
        let invalid = NodeError::InvalidConfigFln {
            fln: "override.json".into(),
            err: detail.into(),
        };
        assert_eq!(
            invalid.to_string(),
            format!("Invalid config file (override.json): {detail}")
        );
    }
}

#[test]
fn join_preserves_stale_peers_and_collects_only_for_local_state() {
    use net_utils::{GossipStatus, Hardfork};
    use node_runtime::{LocalAbciSnapshot, LocalStatusPlan};

    let hardfork = Hardfork {
        version: 1,
        round: 20,
    };
    let peers = [1, 2, 1, 3].map(|n| Ipv4Addr::new(192, 0, 2, n));
    let plan = LocalStatusPlan::Query {
        local: LocalAbciSnapshot {
            height: 100,
            hardfork,
            use_validator_ips: true,
        },
        peers: peers.to_vec(),
    };
    let run = |latest_height, hardfork_height, round, validators: Option<Vec<Ipv4Addr>>| {
        GossipStartup::resolve_join(
            Chain::Testnet,
            &plan,
            |ip, _| {
                Ok((ip != peers[1]).then_some(GossipStatus {
                    hardfork_height,
                    latest_height,
                    hardfork,
                    latest_consensus_round: Some(round),
                }))
            },
            |_| panic!("two distinct replies suffice"),
            || validators.expect("unexpected validator collection"),
        )
    };
    // Even the missing reply and repeated address survive the stale handoff.
    for (height, fork) in [(20_100, 100), (20_099, 101)] {
        let Some(GossipStartup::Fixed(cfg)) = run(height, fork, 419, None).unwrap() else {
            panic!()
        };
        assert_eq!(cfg.root_ips().collect::<Vec<_>>(), peers);
        assert_eq!(cfg.chain, Chain::Testnet);
    }
    // At remote hardfork round + 399 the upgrade returns H. Equality returns H+1.
    assert!(run(20_099, 100, 419, None).unwrap().is_none());
    let fresh = vec![Ipv4Addr::LOCALHOST];
    let Some(GossipStartup::Fixed(cfg)) = run(20_099, 100, 420, Some(fresh.clone())).unwrap()
    else {
        panic!()
    };
    assert_eq!(cfg.root_ips().collect::<Vec<_>>(), fresh);
    // An empty collection must not select Testnet's built-in addresses.
    assert!(
        matches!(run(20_099, 100, 420, Some(vec![])), Err(NodeError::Config(s)) if s.contains("root_node_ips.is_empty()"))
    );
}

#[test]
fn join_collects_checkpoint_validators_without_a_status_query() {
    let validator = Ipv4Addr::new(192, 0, 2, 7);
    let result = GossipStartup::resolve_join(
        Chain::Testnet,
        &node_runtime::LocalStatusPlan::UseLocal,
        |_, _| panic!("unexpected status query"),
        |_| panic!("unexpected retry"),
        || vec![validator],
    )
    .unwrap();
    let Some(GossipStartup::Fixed(cfg)) = result else {
        panic!("no-query local state also returns H+1")
    };
    assert_eq!(cfg.root_ips().collect::<Vec<_>>(), [validator]);
}
