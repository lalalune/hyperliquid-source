use std::process::Command;

use global_constants::ChainName;
use hl_node::cli::{CliAction, CliError, Subcommand, parse_args};
use hl_node::wiring::{api_base_url, workspace_health};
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
        "--abci-state-fln",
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
            "--abci-state-fln",
            "/tmp/s",
            "--node-ip",
            "999.0.0.1",
        ]),
        Err(CliError::InvalidNodeIp("999.0.0.1".to_string()))
    );
    assert_eq!(
        parse_args(["--chain=Testnet", "staking-deposit", "--wei", "-10"]),
        Err(CliError::InvalidU64 {
            option: "wei",
            value: "-10".to_string(),
            reason: "invalid digit found in string",
        })
    );
    assert_eq!(
        parse_args([
            "--chain=Testnet",
            "change-validator-profile",
            "--abci-state-fln",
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
fn workspace_health_links_all_26_first_party_crates() {
    let h = workspace_health(ChainName::Mainnet);
    assert_eq!(h.chain, "Mainnet");
    assert_eq!(h.api_url.as_deref(), Some("https://api.hyperliquid.xyz/"));
    assert_eq!(h.bridge_cid, "0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF7");
    assert_eq!(h.linked_subsystems.len(), 26);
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
    assert!(stdout.contains("subsystems=26"));

    let bad = Command::new(bin).arg("no-such-command").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn address_options_use_the_same_fixed_width_reader_as_the_runtime() {
    let digits = "AbfEDa0012".repeat(4);
    for (command, required, key) in [
        ("delegate", "--wei=13", "validator"),
        ("change-validator-profile", "--abci-state-fln=sample", "signer"),
    ] {
        for text in [digits.clone(), format!("0x00{digits}"), format!("0{digits}")] {
            let flag = format!("--{key}");
            let args = ["--chain=Local", command, required, &flag, &text];
            assert!(matches!(parse_args(args), Ok(CliAction::Command(_))));
            assert!(node_runtime::parse_args(&args).is_ok());
        }
        for text in ["f".repeat(39), format!("0X{digits}"), format!("1{digits}"), "x".repeat(40)] {
            let flag = format!("--{key}={text}");
            let args = ["--chain=Local", command, required, &flag];
            assert_eq!(parse_args(args), Err(CliError::InvalidAddress { option: key, value: text }));
            assert!(node_runtime::parse_args(&args).is_err());
        }
    }
}
