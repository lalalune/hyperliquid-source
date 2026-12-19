use std::process::Command;

use global_constants::ChainName;
use hl_node::cli::{CliAction, CliError, Subcommand, parse_args};
use hl_node::wiring::{api_base_url, startup_crates, workspace_health};
use node115_startup_output::ReplicaStyle;

#[test]
fn reconstructed_binary_requires_a_chain_before_running_an_offline_command() {
    let bin = env!("CARGO_BIN_EXE_hl-node");
    let out = std::process::Command::new(bin)
        .args(["run-non-validator", "--dry-run"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--chain"));
    assert_eq!(
        parse_args(["run-non-validator", "--dry-run"]),
        Err(CliError::MissingRequiredOption("chain"))
    );
}

#[test]
fn sandbox_health_does_not_report_the_local_chain_address() {
    let sample = std::net::Ipv4Addr::new(192, 0, 2, 7);
    assert_eq!(workspace_health(ChainName::Sandbox).api_url, None);
    assert_eq!(workspace_health(ChainName::Local).api_url.as_deref(), Some("http://localhost:3001/"));
    assert_eq!(api_base_url(ChainName::Sandbox, Some(sample)).as_deref(), Some("http://192.0.2.7:3001/"));
    assert_eq!(api_base_url(ChainName::Testnet, Some(sample)).as_deref(), Some("https://api.hyperliquid-testnet.xyz/"));
}

#[test]
fn cli_parses_all_14_node115_subcommands_and_aliases() {
    assert_eq!(Subcommand::ALL.len(), 14);

    let act = parse_args([
        "--chain",
        "Testnet",
        "run-non-validator",
        "--serve-eth-rpc",
        "--serve-info",
        "--write-trades",
        "--replica-cmds-style",
        "actions-and-responses",
        "--dry-run",
    ])
    .unwrap();
    let CliAction::Command(cmd) = act else {
        panic!("expected command");
    };
    assert_eq!(cmd.chain, ChainName::Testnet);
    assert_eq!(cmd.subcommand, Subcommand::RunNonValidator);
    let settings = cmd.output_settings.unwrap();
    assert!(settings.serve_evm_rpc);
    assert!(settings.serve_info);
    assert_eq!(settings.replica_style, ReplicaStyle::ActionsAndResponses);

    let vp = parse_args([
        "--chain=Testnet",
        "change-validator-profile",
        "/tmp/state.rmp",
        "--node-ip",
        "10.0.0.1",
        "--commission-bps",
        "+250",
        "--disable-delegations",
        "false",
        "--unjailed",
    ])
    .unwrap();
    let CliAction::Command(vp_cmd) = vp else {
        panic!("expected validator profile command");
    };
    assert_eq!(vp_cmd.subcommand, Subcommand::ChangeValidatorProfile);
    assert!(vp_cmd.flags.contains("unjailed"));
}

#[test]
fn cli_rejects_invalid_node115_validator_inputs() {
    assert_eq!(
        parse_args([
            "--chain=Testnet",
            "change-validator-profile",
            "/tmp/s",
            "--node-ip",
            "999.0.0.1",
        ]),
        Err(CliError::InvalidNodeIp("999.0.0.1".to_string()))
    );
    assert_eq!(
        parse_args(["--chain=Testnet", "staking-deposit", "-10"]),
        Err(CliError::UnknownOption("-10".to_string()))
    );
    assert_eq!(
        parse_args([
            "--chain=Testnet",
            "change-validator-profile",
            "/tmp/s",
            "--disable-delegations",
            "True",
        ]),
        Err(CliError::InvalidBool {
            option: "disable-delegations",
            value: "True".to_string(),
            reason: "provided string was not `true` or `false`",
        })
    );
    assert_eq!(
        parse_args([
            "--chain=Testnet",
            "run-non-validator",
            "--replica-cmds-style",
            "invalid-style"
        ]),
        Err(CliError::InvalidReplicaStyle("invalid-style".to_string()))
    );

    // AuxStreamConfig mutual-exclusion guard (`node/src/aux.rs` `0x51d0aba`).
    let conflict = parse_args([
        "--chain=Testnet",
        "run-non-validator",
        "--write-fills",
        "--write-trades",
        "--write-order-statuses",
        "--batch-by-block",
        "--stream-with-block-info",
    ]);
    assert!(matches!(conflict, Err(CliError::AuxConfigConflict(_))));

    let ok_aux = parse_args([
        "--chain=Testnet",
        "run-non-validator",
        "--write-fills",
        "--write-trades",
        "--write-order-statuses",
        "--batch-by-block",
    ])
    .unwrap();
    let CliAction::Command(cmd) = ok_aux else {
        panic!("expected command");
    };
    let aux = cmd.aux_config.expect("aux config");
    assert!(aux.batch_by_block);
    assert!(!aux.stream_with_block_info);
    assert_eq!(
        aux.enabled_streams,
        [
            "node_trades",
            "node_fills",
            "node_twap_statuses",
            "node_order_statuses",
            "evm_block_and_receipts",
        ]
    );
}

#[test]
fn cli_aux_writers_follow_setter_order_with_and_without_rpc() {
    for run in ["run-validator", "run-non-validator"] {
        let CliAction::Command(defaults) = parse_args(["--chain=Testnet", run]).unwrap() else {
            panic!("expected command");
        };
        assert_eq!(
            defaults.aux_config.unwrap().enabled_streams,
            ["evm_block_and_receipts"]
        );

        let CliAction::Command(cmd) = parse_args([
            "--chain=Testnet",
            run,
            "--serve-evm-rpc",
            "--write-raw-book-diffs",
            "--write-user-clearinghouse-states=",
            "--write-fills",
            "--stream-with-block-info",
        ])
        .unwrap() else {
            panic!("expected command");
        };
        let settings = cmd.output_settings.unwrap();
        assert!(settings.serve_evm_rpc);
        assert_eq!(
            settings.enabled_writer_names().collect::<Vec<_>>(),
            ["node_fills", "node_raw_book_diffs"]
        );
        let config = cmd.aux_config.unwrap();
        assert!(config.stream_with_block_info);
        assert_eq!(
            config.enabled_streams,
            [
                "node_fills",
                "node_twap_statuses",
                "node_raw_book_diffs",
                "evm_block_and_receipts",
                "dex_user_clearinghouse_states",
            ]
        );
    }
}

#[test]
fn workspace_health_reports_only_direct_common_run_inputs() {
    let h = workspace_health(ChainName::Mainnet);
    assert_eq!(h.chain, "Mainnet");
    assert_eq!(h.api_url.as_deref(), Some("https://api.hyperliquid.xyz/"));
    assert_eq!(h.bridge_cid, "0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF7");
    assert_eq!(h.bincode_roundtrip_len, 1);
    assert_eq!(h.linked_subsystems, startup_crates());
    assert_eq!(
        startup_crates(),
        [
            "node115-startup-output",
            "node-runtime",
            "global-constants",
            "node115-base",
            "bincode-fork",
            "net-utils",
        ]
    );
    for chain in [ChainName::Testnet, ChainName::Local, ChainName::Sandbox] {
        assert_eq!(workspace_health(chain).linked_subsystems, startup_crates());
    }
}

#[test]
fn independent_component_probes_do_not_count_as_startup() {
    use node115_base::cid::Cid;

    let _pdi = node115_assets::PDI_STRIDE;
    assert_eq!(node115_fees::TARGET_SHA256, node115_assets::TARGET_SHA256);
    let _books: node115_orderbook::Books<u32> = node115_orderbook::Books::new();
    assert_eq!(vaults::TARGET_SHA256, node115_assets::TARGET_SHA256);
    assert_eq!(dex_registry::TARGET_SHA256, node115_assets::TARGET_SHA256);
    assert_eq!(l1_shared::TARGET_SHA256, node115_assets::TARGET_SHA256);
    assert_eq!(action_wire::TARGET_SHA256, node115_assets::TARGET_SHA256);
    assert_eq!(action_dispatch::TARGET_SHA256, node115_assets::TARGET_SHA256);
    assert_eq!(clearinghouse::position_risk::asset_decimal_scale(8, 2), Some(1_000_000));
    assert_eq!(
        exchange::token_scaling::scaled_mul_div(100, 0, 5, &[]),
        Ok(Some(500))
    );
    assert_eq!(evm::LT_HASH_LANES, 1024);
    assert_eq!(evm::system::HYPER_EVM_SYSTEM_CONTRACTS.len(), 3);
    assert_eq!(evm::system::SMALL_BLOCK_GAS_LIMIT, 3_000_000);
    assert_eq!(evm::system::BIG_BLOCK_GAS_LIMIT, 30_000_000);
    assert_eq!(evm_rpc::EVM_RPC_CORE_METHODS.len(), 26);
    assert_eq!(evm_rpc::EVM_RPC_EXTRA_METHODS.len(), 2);
    assert_eq!(info_api::INFO_SERVER_SOURCE_PATHS.len(), 7);
    assert_eq!(info_api::INFO_SERVER_PANIC_LOCATION_COUNT, 43);
    const { assert!(bridge::BRIDGE2_SERIALIZED_FIELD_COUNT > 0) };
    assert_eq!(
        bridge::contracts::BRIDGE2_MAINNET_ADDRESS_HEX,
        Cid::Bridge2Mainnet.address_hex()
    );
    assert_eq!(
        bridge::contracts::USDC2_MAINNET_ADDRESS_HEX,
        Cid::Usdc2Mainnet.address_hex()
    );
    assert_eq!(node115_fees::solvency::PROTOCOL_FEE_SCALES.len(), 6);
    assert_eq!(
        node115_staking::withdrawal_queue::MAX_CONCURRENT_WITHDRAWALS_PER_USER,
        5
    );
    assert_eq!(node_runtime::aux::AUX_OUTPUT_STREAMS.len(), 10);
    let _db_block = node115_db::rocks_db::BLOCK_SIZE;
    assert_eq!(
        node115_consensus::timeout_flow::TAG_FIRST_TIMER,
        0x8000_0000_0000_0006
    );
    assert_eq!(node115_staking::admission::ACTION_CLASS_TABLE.len(), 92);
    assert_eq!(
        node115_abci::checkpoint_replay_fixture::DEFAULT_ROOT_CADENCE_MODULUS,
        10_000
    );
    assert_eq!(node_runtime::node_port::NodePort::Gossip.port(), 4001);
}

#[test]
fn compiled_hl_node_binary_runs_offline_version_help_and_dry_run() {
    let bin = env!("CARGO_BIN_EXE_hl-node");

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver.stdout).trim(),
        format!("hl-node {}", node_runtime::cli::NODE115_BUILD_STAMP)
    );

    let dry = Command::new(bin)
        .args([
            "--chain",
            "Mainnet",
            "run-non-validator",
            "--serve-eth-rpc",
            "--replica-cmds-style",
            "recent-actions",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(stdout.contains("chain=Mainnet"));
    assert!(stdout.contains("replica_style=recent-actions"));
    assert!(stdout.contains("serve_evm_rpc=true"));
    let count = format!("subsystems={}", startup_crates().len());
    assert!(stdout.split_whitespace().any(|field| field == count));

    // run-validator first loads {HOME}/hl/hyperliquid_data/node_config.json (hl_node.rs:444).
    let home = std::env::temp_dir().join(format!("hl-workspace-validator-{}", std::process::id()));
    let config = home.join("hl/hyperliquid_data");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("node_config.json"),
        br#"{"key":"0x0000000000000000000000000000000000000000000000000000000000000001"}"#,
    )
    .unwrap();
    let validator = Command::new(bin)
        .current_dir(&home)
        .env("HOME", &home)
        .args(["--chain", "Testnet", "run-validator", "--dry-run"])
        .output()
        .unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    assert!(validator.status.success());
    let stdout = String::from_utf8_lossy(&validator.stdout);
    assert!(stdout.split_whitespace().any(|field| field == count));

    let bad = Command::new(bin).arg("no-such-command").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn address_options_use_the_same_fixed_width_reader_as_the_runtime() {
    let digits = "AbfEDa0012".repeat(4);
    for (command, required, key) in [
        ("delegate", "13", "validator"),
        ("change-validator-profile", "sample", "signer"),
    ] {
        let args_for = |flag: &str, text: &str| -> Vec<String> {
            let mut args = vec!["--chain=Local".to_string(), command.to_string()];
            if key == "validator" {
                args.extend([text.to_string(), required.to_string()]);
            } else {
                args.extend([required.to_string(), flag.to_string()]);
            }
            args
        };
        for text in [digits.clone(), format!("0x00{digits}"), format!("0{digits}")] {
            let args = args_for(&format!("--{key}={text}"), &text);
            assert!(matches!(parse_args(args.clone()), Ok(CliAction::Command(_))));
            assert!(node_runtime::parse_args(&args).is_ok());
        }
        for text in ["f".repeat(39), format!("0X{digits}"), format!("1{digits}"), "x".repeat(40)] {
            let args = args_for(&format!("--{key}={text}"), &text);
            assert_eq!(parse_args(args.clone()), Err(CliError::InvalidAddress { option: key, value: text }));
            assert!(node_runtime::parse_args(&args).is_err());
        }
    }
}
