use node_runtime::{Command, NodeError, OutputSettings, parse_args};
use serde_json::{Value, json};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-012-node115-command-payloads/payloads.jsonl");

fn address(bytes: [u8; 20]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn settings(tag: u8, s: OutputSettings) -> Value {
    let mut fields = vec![
        json!(tag),
        json!(
            s.user_clearinghouse_states
                .as_deref()
                .map(|v| std::str::from_utf8(v).unwrap())
        ),
    ];
    let enabled = s.enabled_writer_names().collect::<Vec<_>>();
    for writer in [
        "node_trades",
        "node_fills",
        "node_raw_book_diffs",
        "node_order_statuses",
        "misc_events",
        "hip3_oracle_updates",
        "system_and_core_writer_actions",
    ] {
        fields.push(json!(u8::from(enabled.contains(&writer))));
    }
    for flag in [
        s.disable_output_file_buffering,
        s.batch_by_block,
        s.stream_with_block_info,
        s.serve_evm_rpc,
        s.serve_info,
    ] {
        fields.push(json!(u8::from(flag)));
    }
    fields.push(json!(s.replica_style as u8));
    Value::Array(fields)
}

// Compare only active payloads. The enum's Rust layout is not part of this test.
fn fields(cmd: Command) -> Value {
    match cmd {
        Command::ChangeValidatorProfile {
            abci_state_fln,
            node_ip,
            name,
            description,
            unjailed,
            disable_delegations,
            commission_bps,
            signer,
        } => json!([
            u8::from(commission_bps.is_some()),
            abci_state_fln,
            node_ip.map(|v| v.to_string()),
            name,
            description,
            u8::from(unjailed),
            disable_delegations.map_or(2, u8::from),
            commission_bps,
            signer.map(address)
        ]),
        Command::RunNonValidator { output } => settings(2, output),
        Command::RunValidator { output } => settings(3, output),
        Command::TranslateAbciState { in_fln, out_fln } => json!([4, in_fln, out_fln]),
        Command::SendSignedAction { action } => json!([5, action]),
        Command::Delegate {
            validator,
            wei,
            undelegate,
        } => json!([6, address(validator), wei, u8::from(undelegate)]),
        Command::StakingDeposit { wei } => json!([7, wei]),
        Command::StakingWithdrawal { wei } => json!([8, wei]),
        Command::PrintAddress => json!([9]),
        Command::SendSlackAlert { msg } => json!([10, msg]),
        Command::CheckReachability { abci_state_fln } => json!([11, abci_state_fln]),
        Command::ComputeReferrerStates {
            abci_state_fln,
            out_fln,
        } => json!([12, abci_state_fln, out_fln]),
        Command::ComputeL4Snapshots {
            abci_state_fln,
            out_fln,
            include_users,
            include_trigger_orders,
        } => json!([
            13,
            abci_state_fln,
            out_fln,
            u8::from(include_users),
            u8::from(include_trigger_orders)
        ]),
        Command::ApproveNonExpiringAgent => json!([15]),
    }
}

/// Required values in declaration order. The vectors name every value by its
/// clap id (`--in-fln=from`); node #115 takes these positionally
/// (RE-012-node115-cli-structopt-derive), so each one is passed as a bare value.
fn positional(command: &str) -> &'static [&'static str] {
    match command {
        "translate-abci-state" => &["in-fln", "out-fln"],
        "send-signed-action" => &["action"],
        "check-reachability" | "change-validator-profile" => &["abci-state-fln"],
        "compute-referrer-states" | "compute-l4-snapshots" => &["abci-state-fln", "out-fln"],
        "delegate" => &["validator", "wei"],
        "staking-deposit" | "staking-withdrawal" => &["wei"],
        "send-slack-alert" => &["msg"],
        _ => &[],
    }
}

#[test]
fn command_fields_and_first_failure_follow_the_extractor() {
    assert_eq!(VECTORS.lines().count(), 385);
    for line in VECTORS.lines() {
        let (named, expected): (Vec<String>, Value) = serde_json::from_str(line).unwrap();
        let required = positional(&named[0]);
        let mut args = vec!["--chain=Local".to_string()];
        let mut values = Vec::new();
        for arg in &named {
            let value = arg.strip_prefix("--").and_then(|a| a.split_once('='))
                .filter(|(name, _)| required.contains(name));
            match value {
                Some((_, value)) => values.push(value.to_string()),
                None => args.push(arg.clone()),
            }
        }
        // A value such as "-1" can only follow the "--" terminator.
        if values.iter().any(|v| v.starts_with('-') && v != "-") {
            args.push("--".into());
        }
        args.extend(values);
        // Positionals fill in order, so the first absent one is the next in line.
        let given = named.iter().filter(|a| required.iter().any(|n| a.starts_with(&format!("--{n}=")))).count();
        let parsed = parse_args(&args);
        if let Some(kind) = expected[0].as_str() {
            let NodeError::Cli(message) = parsed.unwrap_err() else {
                panic!("{line}")
            };
            let key = expected[1].as_str().unwrap();
            match kind {
                "missing" => {
                    assert!(required.contains(&key), "{line}");
                    assert_eq!(message, format!("missing required argument <{}>", required[given]));
                }
                "invalid" => match key {
                    "node-ip" => assert_eq!(message, "NodeIpParseError"),
                    "validator" => assert_eq!(message, "Parse CValidator"),
                    "replica-cmds-style" => assert!(message.starts_with("Matching variant not found for --replica-cmds-style:")),
                    _ => assert!(message.contains(&format!("--{key}")), "{message} {line}"),
                },
                _ => panic!("{line}"),
            }
        } else {
            assert_eq!(fields(parsed.unwrap().command), expected, "{line}");
        }
    }
}

#[test]
fn foreign_options_cannot_change_a_command_payload() {
    for (command, option) in [
        ("send-signed-action", "9"),
        ("send-signed-action", "--staking-withdrawal"),
        ("send-signed-action", "--undelegate"),
        ("send-signed-action", "hello"),
        ("approve-non-expiring-agent", "--max"),
        ("print-address", "--signer=bad"),
        ("run-validator", "--write-unknown=false"),
        ("run-non-validator", "--unjailed"),
        ("staking-withdrawal", "--undelegate"),
        ("check-reachability", "other"),
        ("change-validator-profile", "--name"),
    ] {
        let mut args = vec!["--chain=Local", command];
        match command {
            "send-signed-action" => args.push("{}"),
            "staking-withdrawal" => args.push("1"),
            "check-reachability" | "change-validator-profile" => args.push("a"),
            _ => {}
        }
        assert!(parse_args(&args).is_ok());
        args.push(option);
        assert!(parse_args(&args).is_err(), "{args:?}");
    }
}
