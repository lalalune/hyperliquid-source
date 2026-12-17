//! Target-grounded and adversarial behavioral suite for `node-runtime` (Issue #3927,
//! Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! Covers binary-anchored invariants from `RE-012-node115-node-runtime-closure` and
//! `RE-012-node115-node-runtime-crate` across:
//! - `node/src/hl_node.rs` CLI parsing, flag validation, hidden `--serve-eth-rpc` alias,
//!   and subcommand/action boundaries (`0x92ab52..0x92adc5`, `0x5658d67`, `0x2ac9cb0`)
//! - `node/src/node_port.rs` 7-variant jump table (`0x9394e8`, `0x5a5e3eb..0x5a5e8c4`)
//! - `node/src/gossip_config.rs` `GossipConfigInner` (`0x90f9aa`), `root_node_ips` non-empty
//!   assertion (`0x92a75d`), and 3-word mtime metadata gate (`node115-gossip-reload`)
//! - `node/src/local_abci_state.rs` (`0x2adce40..0x2ae00f8`) scheduled-freeze hardfork
//!   advancement, `540s`/`840s` max-age boundary, `20_000` lag cutoff (`0x4e20`),
//!   `400`-round upgrade window (`0x190`), and single-peer vs 2-peer quorum rules
//! - `node/src/firewall_ips.rs` (`0x4d56d10`, `.rodata 0x439ec6`, `0x605d88`) asymmetric
//!   diffs and reachability diagnostics
//! - `node/src/aux.rs`, `channel.rs`, `group_and_seq_sampler.rs`, `utils.rs` (`0x51cf360`,
//!   `0x2e071c0`, `0x5b298d0`, `0x2ae1690`) mutual-exclusion, biased priority drain,
//!   non-finite latency clamping, and panic-safe nested-runtime guard
//! - `node/src/restart.rs` exponential backoff cap (`30.0s`) and counter reset

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use net_utils::{GossipStatus, Hardfork};
use node_runtime::{
    AUX_BATCH_VS_STREAM_CONFLICT_MSG, AUX_OUTPUT_STREAMS, AuxStreamConfig, Chain, Command,
    ConnectionRegistry, ConnectionRejectReason, DEFAULT_RESTART_CAP_SECS, FirewallDiff,
    FirewallIps, GossipConfigInner, GossipConfigReloader, GroupAndSeqSampler,
    LocalAbciCheckpoint, LocalAbciSnapshot, LocalStateDecision, LocalStatusPlan,
    MAX_LOCAL_HEIGHT_LAG, NESTED_RUNTIME_ERROR_MSG, NODE115_BUILD_STAMP, NodePort,
    OVERRIDE_GOSSIP_CONFIG_FILENAME, PriorityChannel, RestartSupervisor, STATUS_QUERY_TIMEOUT,
    STATUS_RETRY_DELAY, UNREACHABLE_PEERS_MSG, UPGRADE_ROUND_WINDOW, block_on_sync,
    check_peer_reachability, evaluate_local_abci_state, metadata_gate_opens, parse_args,
};

#[test]
fn node_port_table_roundtrips_all_seven_node115_ports_and_rejects_unknown() {
    let expected: [(u8, NodePort, u16, bool); 7] = [
        (0, NodePort::Gossip, 4001, false),
        (1, NodePort::GossipRpc, 4002, false),
        (2, NodePort::Consensus, 4003, false),
        (3, NodePort::NvStream, 4004, false),
        (4, NodePort::ConsensusAux, 4005, false),
        (5, NodePort::EvmKvs, 3998, true),
        (6, NodePort::AbciStream, 3999, true),
    ];

    for (disc, variant, port, uncompressed) in expected {
        assert_eq!(variant as u8, disc);
        assert_eq!(variant.port(), port);
        assert_eq!(variant.is_local_uncompressed(), uncompressed);
        assert_eq!(NodePort::from_port(port), Some(variant));
        assert_eq!(
            variant.listen_address(),
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into()
        );
    }

    for invalid in [0u16, 3997, 4000, 4006, 8080, u16::MAX] {
        assert_eq!(NodePort::from_port(invalid), None);
    }
}

#[test]
fn cli_enforces_node115_chain_position_validators_and_adversarial_inputs() {
    assert_eq!(
        NODE115_BUILD_STAMP,
        "28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false"
    );

    // Exact 4 chain spellings from .rodata 0x92ab52; lowercase/unknown must be rejected.
    for (text, chain) in [
        ("Local", Chain::Local),
        ("Sandbox", Chain::Sandbox),
        ("Testnet", Chain::Testnet),
        ("Mainnet", Chain::Mainnet),
    ] {
        assert_eq!(Chain::parse(text).unwrap(), chain);
        assert_eq!(chain.as_str(), text);
    }
    for bad in ["", "mainnet", "TESTNET", "Devnet", "Mainnet "] {
        assert!(Chain::parse(bad).is_err(), "unexpectedly accepted chain {bad:?}");
    }

    // --chain is required and must precede the subcommand
    assert!(parse_args(&["run-non-validator"]).is_err());
    assert!(parse_args(&["run-non-validator", "--chain", "Mainnet"]).is_err());
    assert!(parse_args(&["--chain", "Mainnet", "run-non-validator", "--chain", "Testnet"]).is_err());
    assert!(parse_args(&["--chain"]).is_err());
    assert!(parse_args(&["--chain", "Mainnet"]).is_err());

    // The split at 0x1631b16 precedes alias lookup. An attached suffix
    // leaves the RPC switch set, while a separate positional value fails.
    let parsed = parse_args(&["--chain", "Mainnet", "run-non-validator", "--serve-eth-rpc=true"]).unwrap();
    assert!(matches!(parsed.command, Command::RunNonValidator { output } if output.serve_evm_rpc));
    for name in ["--serve-eth-rpX=true", "--serve-evm-rpcx", "--write-fill"] {
        let error = parse_args(&["--chain", "Mainnet", "run-non-validator", "--replica-cmds-style=X", name])
            .unwrap_err();
        assert!(error.to_string().contains("Found argument"), "{error}");
    }
    assert!(
        parse_args(&["--chain", "Mainnet", "run-non-validator", "--serve-evm-rpc", "1"]).is_err()
    );

    // Pending-value options must reject bare flags without a value
    assert!(
        parse_args(&["--chain", "Mainnet", "run-non-validator", "--replica-cmds-style"]).is_err()
    );

    // Numeric / IP / bool validators on change-validator-profile & send-signed-action
    assert!(
        parse_args(&[
            "--chain",
            "Mainnet",
            "change-validator-profile", "--abci-state-fln=state.rmp",
            "--node-ip",
            "999.0.0.1"
        ])
        .is_err()
    );
    assert!(
        parse_args(&[
            "--chain",
            "Mainnet",
            "change-validator-profile", "--abci-state-fln=state.rmp",
            "--disable-delegations",
            "TRUE"
        ])
        .is_err()
    );
    assert!(
        parse_args(&[
            "--chain",
            "Mainnet",
            "change-validator-profile", "--abci-state-fln=state.rmp",
            "--commission-bps",
            "-1"
        ])
        .is_err()
    );
    assert!(
        parse_args(&[
            "--chain",
            "Mainnet",
            "send-signed-action",
            "--action",
            "{}",
            "--wei",
            "18446744073709551616"
        ])
        .is_err()
    );

    // Valid change-validator-profile with all validators passing
    let parsed = parse_args(&[
        "--chain=Testnet",
        "change-validator-profile", "--abci-state-fln=state.rmp",
        "--node-ip",
        "10.20.30.40",
        "--disable-delegations",
        "true",
        "--commission-bps",
        "100",
        "--description",
        "val-115",
    ])
    .unwrap();
    assert_eq!(parsed.chain, Chain::Testnet);
    assert_eq!(
        parsed.command,
        Command::ChangeValidatorProfile {
            abci_state_fln: "state.rmp".into(),
            name: None,
            unjailed: false,
            node_ip: Some(Ipv4Addr::new(10, 20, 30, 40)),
            description: Some("val-115".into()),
            disable_delegations: Some(true),
            commission_bps: Some(100),
            signer: None,
        }
    );
}

#[test]
fn gossip_config_rejects_empty_roots_and_gates_reloads_on_three_word_mtime_tuple() {
    assert_eq!(OVERRIDE_GOSSIP_CONFIG_FILENAME, "override_gossip_config.json");

    let empty = GossipConfigInner {
        root_node_ips: vec![],
        ..GossipConfigInner::default_for_chain(Chain::Mainnet, vec![Ipv4Addr::new(1, 2, 3, 4)])
            .unwrap()
    };
    assert!(empty.validate().is_err());

    let cfg =
        GossipConfigInner::default_for_chain(Chain::Testnet, vec![Ipv4Addr::new(10, 0, 0, 1)])
            .unwrap();
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.effective_peer_limit(),
        GossipConfigInner::DEFAULT_GOSSIP_PEERS
    );

    // Metadata gate opens iff the 3-word stamp strictly changed
    assert!(!metadata_gate_opens([100, 200, 300], [100, 200, 300]));
    assert!(metadata_gate_opens([101, 200, 300], [100, 200, 300]));
    assert!(metadata_gate_opens([100, 201, 300], [100, 200, 300]));
    assert!(metadata_gate_opens([100, 200, 301], [100, 200, 300]));

    let mut reloader = GossipConfigReloader::new(cfg.clone(), [10, 20, 30]).unwrap();
    // Same stamp -> no-op reload even if candidate has invalid empty roots
    assert!(!reloader.try_reload([10, 20, 30], empty.clone()).unwrap());
    // Changed stamp with invalid empty roots -> error and original config & stamp preserved
    assert!(reloader.try_reload([11, 20, 30], empty).is_err());
    assert_eq!(reloader.current().root_node_ips, cfg.root_node_ips);
    assert_eq!(reloader.cached_stamp(), [10, 20, 30]);
    // Changed stamp with valid new config -> accepted and stamp advanced
    let updated = GossipConfigInner::default_for_chain(
        Chain::Testnet,
        vec![Ipv4Addr::new(10, 0, 0, 9)],
    )
    .unwrap();
    assert!(reloader.try_reload([11, 20, 30], updated.clone()).unwrap());
    assert_eq!(reloader.current().root_node_ips, updated.root_node_ips);
    assert_eq!(reloader.cached_stamp(), [11, 20, 30]);
}

#[test]
fn local_abci_state_enforces_exact_node115_freeze_age_lag_and_upgrade_boundaries() {
    assert_eq!(STATUS_QUERY_TIMEOUT, Duration::from_secs(10));
    assert_eq!(STATUS_RETRY_DELAY, Duration::from_secs(2));
    assert_eq!(MAX_LOCAL_HEIGHT_LAG, 20_000);
    assert_eq!(UPGRADE_ROUND_WINDOW, 400);

    // 1. Freeze height < current height panics with exact #115 assertion message
    let mut bad_cp = LocalAbciCheckpoint {
        height: 100,
        round: 10,
        hardfork_height: 0,
        hardfork: Hardfork { version: 1, round: 0 },
        scheduled_freeze_height: Some(99),
    };
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        bad_cp.prepare(Duration::from_secs(0), Some(&[Ipv4Addr::LOCALHOST]), Vec::new)
    }));
    assert!(panicked.is_err());

    // 2. Without freeze: max_age = 540s; 540s uses local, 541s queries roots
    let roots = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];
    let mut fresh = LocalAbciCheckpoint {
        height: 500,
        round: 50,
        hardfork_height: 0,
        hardfork: Hardfork { version: 2, round: 0 },
        scheduled_freeze_height: None,
    };
    assert_eq!(
        fresh.prepare(Duration::from_secs(540), Some(&roots), Vec::new),
        LocalStatusPlan::UseLocal
    );
    assert!(matches!(
        fresh.prepare(Duration::from_secs(541), Some(&roots), Vec::new),
        LocalStatusPlan::Query { .. }
    ));

    // 3. Scheduled freeze at exact current height advances hardfork & extends max_age to 840s
    let mut freezing = LocalAbciCheckpoint {
        height: 1000,
        round: 250,
        hardfork_height: 0,
        hardfork: Hardfork { version: 3, round: 10 },
        scheduled_freeze_height: Some(1000),
    };
    assert_eq!(
        freezing.prepare(Duration::from_secs(840), Some(&roots), Vec::new),
        LocalStatusPlan::UseLocal
    );
    assert_eq!(freezing.hardfork_height, 1000);
    assert_eq!(freezing.hardfork, Hardfork { version: 4, round: 250 });
    assert_eq!(freezing.scheduled_freeze_height, None);

    // 4. Lag boundary: local.height + 20_000 <= remote.latest_height is StaleTooFarBehind; +19_999 is UseLocal
    let local = LocalAbciSnapshot {
        height: 100_000,
        hardfork: Hardfork { version: 5, round: 1000 },
        use_validator_ips: false,
    };
    let remote_exact_lag = GossipStatus {
        latest_height: 120_000,
        hardfork_height: 90_000,
        hardfork: Hardfork { version: 5, round: 1000 },
        latest_consensus_round: Some(1500),
    };
    let remote_within_lag = GossipStatus {
        latest_height: 119_999,
        ..remote_exact_lag
    };
    assert_eq!(
        evaluate_local_abci_state(local, &[remote_exact_lag]),
        LocalStateDecision::InsufficientRpcStatuses
    );
    assert_eq!(
        evaluate_local_abci_state(local, &[remote_exact_lag, remote_exact_lag]),
        LocalStateDecision::StaleTooFarBehind
    );
    assert_eq!(
        evaluate_local_abci_state(local, &[remote_within_lag, remote_within_lag]),
        LocalStateDecision::UseLocal
    );

    // 5. Upgrade window boundary: use_validator_ips=true & remote.hardfork.round + 400 > remote_round (strict)
    let val_local = LocalAbciSnapshot {
        height: 100_000,
        hardfork: Hardfork { version: 5, round: 1000 },
        use_validator_ips: true,
    };
    let remote_in_upgrade = GossipStatus {
        latest_height: 100_050,
        hardfork_height: 100_000,
        hardfork: Hardfork { version: 5, round: 1000 },
        latest_consensus_round: Some(1399), // 1000 + 400 > 1399 -> InitializeForUpgrade
    };
    let remote_at_boundary = GossipStatus {
        latest_consensus_round: Some(1400), // 1000 + 400 == 1400 -> UseLocal
        ..remote_in_upgrade
    };
    let remote_none_round = GossipStatus {
        latest_consensus_round: None, // None -> InitializeForUpgrade
        ..remote_in_upgrade
    };
    assert_eq!(
        evaluate_local_abci_state(val_local, &[remote_in_upgrade, remote_in_upgrade]),
        LocalStateDecision::InitializeForUpgrade
    );
    assert_eq!(
        evaluate_local_abci_state(val_local, &[remote_none_round, remote_none_round]),
        LocalStateDecision::InitializeForUpgrade
    );
    assert_eq!(
        evaluate_local_abci_state(val_local, &[remote_at_boundary, remote_at_boundary]),
        LocalStateDecision::UseLocal
    );
}

#[test]
fn firewall_aux_priority_channel_sampler_restart_and_nested_runtime_contracts() {
    // Firewall asymmetric diffs & reachability failure diagnostic
    let ip1 = Ipv4Addr::new(10, 0, 0, 1);
    let ip2 = Ipv4Addr::new(10, 0, 0, 2);
    let ip3 = Ipv4Addr::new(10, 0, 0, 3);
    let mut fw = FirewallIps::new([ip1, ip2]);
    let abci: BTreeSet<Ipv4Addr> = [ip2, ip3].into_iter().collect();
    assert_eq!(
        fw.sync_to_abci(&abci),
        FirewallDiff {
            abci_minus_firewall: [ip3].into_iter().collect(),
            firewall_minus_abci: [ip1].into_iter().collect(),
        }
    );
    assert!(!fw.is_allowed(ip1) && fw.is_allowed(ip2) && fw.is_allowed(ip3));
    assert!(check_peer_reachability(&[]).is_ok());
    let reach_err = check_peer_reachability(&[ip1]).unwrap_err();
    assert!(reach_err.starts_with(UNREACHABLE_PEERS_MSG));

    // Aux mutual exclusion + unknown stream rejection
    assert_eq!(AUX_OUTPUT_STREAMS.len(), 10);
    let conflict = AuxStreamConfig {
        batch_by_block: true,
        stream_with_block_info: true,
        enabled_streams: vec![],
    };
    assert!(conflict.validate().unwrap_err().to_string().contains(AUX_BATCH_VS_STREAM_CONFLICT_MSG));
    let bad_stream = AuxStreamConfig {
        batch_by_block: false,
        stream_with_block_info: false,
        enabled_streams: vec!["not_a_real_node115_stream"],
    };
    assert!(bad_stream.validate().is_err());

    // PriorityChannel drains all high before any normal, respects capacity bound
    let mut ch = PriorityChannel::new(2);
    assert!(ch.try_send_normal("n1").is_ok());
    assert!(ch.try_send_normal("n2").is_ok());
    assert_eq!(ch.try_send_normal("n3"), Err("n3"));
    assert!(ch.try_send_high("h1").is_ok());
    assert!(ch.try_send_high("h2").is_ok());
    assert_eq!(ch.try_send_high("h3"), Err("h3"));
    assert_eq!(
        [ch.try_recv(), ch.try_recv(), ch.try_recv(), ch.try_recv(), ch.try_recv()],
        [Some("h1"), Some("h2"), Some("n1"), Some("n2"), None]
    );

    // GroupAndSeqSampler clamps NaN, +inf, -inf, negative to 0.0
    let mut sampler = GroupAndSeqSampler::new();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.001] {
        sampler.record_secs(7, bad);
    }
    sampler.record_nanos(7, 1_500_000_000);
    let st = sampler.stats(7).unwrap();
    assert_eq!(st.count, 5);
    assert!((st.total_secs - 1.5).abs() < 1e-9);
    assert!((st.max_secs - 1.5).abs() < 1e-9);

    // Nested runtime guard rejects re-entry and recovers cleanly after an inner panic
    let outer = block_on_sync(|| {
        let nested = block_on_sync(|| 123);
        assert!(nested.unwrap_err().to_string().contains(NESTED_RUNTIME_ERROR_MSG));
        42
    });
    assert_eq!(outer.unwrap(), 42);
    let panicked = catch_unwind(|| {
        let _ = block_on_sync(|| -> () { panic!("inner failure") });
    });
    assert!(panicked.is_err());
    // ResetGuard must have cleared the TLS flag on unwind
    assert_eq!(block_on_sync(|| 99).unwrap(), 99);

    // RestartSupervisor exponential backoff: min(2^attempts, 30.0) - 1.0
    // attempts=0 -> 2^0-1 = 0 -> Immediate; attempts=1 -> 1s; attempts=2 -> 3s; ... capped at 29s
    let mut sup = RestartSupervisor::default();
    assert_eq!(sup.cap_secs, DEFAULT_RESTART_CAP_SECS);
    assert_eq!(sup.next_wait(), node_runtime::WaitPlan::Immediate);
    assert_eq!(
        sup.next_wait(),
        node_runtime::WaitPlan::Timer(Duration::from_secs(1))
    );
    assert_eq!(
        sup.next_wait(),
        node_runtime::WaitPlan::Timer(Duration::from_secs(3))
    );
    for _ in 0..10 {
        let _ = sup.next_wait();
    }
    assert_eq!(
        sup.next_wait(),
        node_runtime::WaitPlan::Timer(Duration::from_secs(29))
    );
    sup.reset();
    assert_eq!(sup.attempts, 0);
    assert_eq!(sup.next_wait(), node_runtime::WaitPlan::Immediate);

    // ConnectionRegistry eviction + rejection precedence
    let now = Instant::now();
    let mut reg = ConnectionRegistry::new(true, Duration::from_secs(30));
    assert!(reg.admit_connection(ip1, true, true, Duration::from_millis(5000), now).is_ok());
    assert_eq!(
        reg.admit_connection(ip2, true, true, Duration::from_millis(5001), now),
        Err(ConnectionRejectReason::ChecksTimedOut)
    );
    let evicted = reg.evict_expired(now + Duration::from_secs(31));
    assert_eq!(evicted, vec![ip1]);
    assert!(reg.is_empty());
}
