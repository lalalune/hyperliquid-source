//! CLI parsing and validation matching node #115 `node/src/hl_node.rs`
//! (`.rodata` `0x92ab70..0x92ade0`, `node115-cli-validators`, `node115-startup-output`).

use std::collections::HashMap;
use std::net::Ipv4Addr;

use node115_cli_validators::{accepts_lowercase_bool, accepts_u64_decimal, validate_node_ip};
use node115_startup_output::{OutputSettings, ReplicaStyle};

use crate::error::NodeError;

/// Observed build metadata string at `.rodata 0x92a8d9` in node #115.
pub const NODE115_BUILD_STAMP: &str =
    "28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false";

pub const PROGRAM_NAME: &str = "hl-node";
pub const PROGRAM_VERSION: &str = "0.1.0";
pub const PROGRAM_ABOUT: &str = "Reference implementation of Hyperliquid protocol";

/// Chain identifiers observed at `.rodata 0x92ab52` (`Local`, `Sandbox`, `Testnet`, `Mainnet`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Deserialize)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

impl From<global_constants::ChainName> for Chain {
    fn from(chain: global_constants::ChainName) -> Self {
        use global_constants::ChainName;
        match chain {
            ChainName::Local => Self::Local,
            ChainName::Sandbox => Self::Sandbox,
            ChainName::Testnet => Self::Testnet,
            ChainName::Mainnet => Self::Mainnet,
        }
    }
}

/// Root validator at 0x564df90. The recursive child parse must succeed
/// before its parent visits these values (0x1633e56, 0x16343d1).
#[derive(Debug, PartialEq, Eq)]
pub enum ChainError<'a> {
    Missing,
    Invalid(&'a str),
    Repeated,
}

pub fn validate_chains<'a>(
    values: &[&'a str],
) -> Result<global_constants::ChainName, ChainError<'a>> {
    use global_constants::ChainName;
    let mut selected = None;
    for &value in values {
        selected = Some(match value {
            "Local" => ChainName::Local,
            "Sandbox" => ChainName::Sandbox,
            "Testnet" => ChainName::Testnet,
            "Mainnet" => ChainName::Mainnet,
            _ => return Err(ChainError::Invalid(value)),
        });
    }
    // As for child values, all callbacks precede the test at 0x1651a06.
    if values.len() > 1 {
        return Err(ChainError::Repeated);
    }
    selected.ok_or(ChainError::Missing)
}

impl From<ChainError<'_>> for NodeError {
    fn from(error: ChainError<'_>) -> Self {
        Self::Cli(match error {
            ChainError::Missing => "The chain is required".into(),
            ChainError::Invalid(value) => format!("Matching variant not found for --chain: {value:?}"),
            ChainError::Repeated => "The argument '--chain' was provided more than once, but cannot be used multiple times".into(),
        })
    }
}

impl Chain {
    pub fn parse(s: &str) -> Result<Self, NodeError> {
        Ok(validate_chains(&[s])?.into())
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Sandbox => "Sandbox",
            Self::Testnet => "Testnet",
            Self::Mainnet => "Mainnet",
        }
    }
}

/// Commands supported by the runtime parser, including both native run modes.
/// `serve-eth-rpc` is a hidden `--serve-evm-rpc` flag alias, not a subcommand.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    RunNonValidator {
        output: OutputSettings,
    },
    RunValidator {
        output: OutputSettings,
    },
    TranslateAbciState {
        in_fln: String,
        out_fln: String,
    },
    SendSignedAction {
        action: String,
        wei: Option<u64>,
        undelegate: bool,
        staking_withdrawal: bool,
        msg: Option<String>,
    },
    CheckReachability {
        abci_state_fln: String,
    },
    ComputeReferrerStates {
        abci_state_fln: String,
        out_fln: String,
    },
    ComputeL4Snapshots {
        abci_state_fln: String,
        out_fln: String,
        include_users: bool,
        include_trigger_orders: bool,
    },
    ChangeValidatorProfile {
        node_ip: Option<Ipv4Addr>,
        description: Option<String>,
        disable_delegations: Option<bool>,
        commission_bps: Option<u64>,
        signer: Option<String>,
    },
    ApproveNonExpiringAgent {
        max: bool,
    },
}

impl Command {
    /// Decode the action at dispatch time, after flag parsing. The caller supplies
    /// the action schema. An unrelated command has no action to decode.
    ///
    /// # Panics
    /// Malformed actions, including extra JSON after the value, fail at the
    /// `hl_node.rs:214` boundary shared by both #115 dispatchers.
    pub fn parse_action<'de, A: serde::Deserialize<'de>>(&'de self) -> Option<A> {
        match self {
            Self::SendSignedAction { action, .. } => {
                Some(expect_action(serde_json::from_str(action)))
            }
            _ => None,
        }
    }
}

/// Consume the decoder's result at 0x2ac9cb0 and 0x2cac9f0.
///
/// # Panics
/// Includes the decoder's Debug diagnostic if deserialization failed.
#[inline(never)]
pub fn expect_action<A>(result: Result<A, serde_json::Error>) -> A {
    result.expect("could not parse action")
}

/// Consume the caller's wallet result at 0x2ac9c40 and 0x2cac980.
/// Construction and use of the wallet remain with the caller.
///
/// # Panics
/// Includes the error's Debug diagnostic if construction failed.
#[inline(never)]
pub fn expect_generated_wallet<W, E: std::fmt::Debug>(result: Result<W, E>) -> W {
    result.expect("invalid generated wallet key")
}

/// Top-level parsed CLI arguments (`--chain <Chain> <subcommand> [flags...]`).
#[derive(Debug, PartialEq, Eq)]
pub struct CliArgs {
    pub chain: Chain,
    pub command: Command,
}

/// Parse an argument vector (excluding argv[0]) using node #115's exact CLI flag
/// names, validators (`node115-cli-validators`), and output settings reader
/// (`node115-startup-output`).
pub fn parse_args<S: AsRef<str>>(args: &[S]) -> Result<CliArgs, NodeError> {
    let mut chains = Vec::new();
    let mut subcmd_idx = None;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_ref();
        if tok == "--chain" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| NodeError::Cli("missing value for --chain".into()))?;
            chains.push(val.as_ref());
            i += 2;
        } else if let Some(rest) = tok.strip_prefix("--chain=") {
            chains.push(rest);
            i += 1;
        } else if !tok.starts_with('-') {
            subcmd_idx = Some(i);
            break;
        } else {
            return Err(NodeError::Cli(format!("unexpected top-level flag: {tok}")));
        }
    }

    if chains.is_empty() {
        return Err(ChainError::Missing.into());
    }
    let idx = subcmd_idx.ok_or_else(|| NodeError::Cli("missing subcommand".into()))?;
    let subcmd = args[idx].as_ref();
    let rest: Vec<&str> = args[idx + 1..].iter().map(AsRef::as_ref).collect();
    let (flags, values) = parse_flags(&rest, subcmd)?;

    let command = match subcmd {
        "run-non-validator" | "run-validator" => {
            let output = OutputSettings::read(
                |name| flags.contains_key(name),
                |name| {
                    values
                        .get(name)
                        .map(|s| s.as_bytes())
                        .or_else(|| (name == "replica-cmds-style").then_some(b"actions".as_slice()))
                },
            )
            .map_err(|e| NodeError::Cli(format!("invalid output settings: {e:?}")))?;
            if subcmd == "run-validator" {
                Command::RunValidator { output }
            } else {
                Command::RunNonValidator { output }
            }
        }
        "translate-abci-state" => Command::TranslateAbciState {
            in_fln: require_val(&values, "in-fln")?,
            out_fln: require_val(&values, "out-fln")?,
        },
        "send-signed-action" => Command::SendSignedAction {
            action: require_val(&values, "action")?,
            // Retain the public shape. Only --action belongs to this child.
            wei: None,
            undelegate: false,
            staking_withdrawal: false,
            msg: None,
        },
        "check-reachability" => Command::CheckReachability {
            abci_state_fln: require_val(&values, "abci-state-fln")?,
        },
        "compute-referrer-states" => Command::ComputeReferrerStates {
            abci_state_fln: require_val(&values, "abci-state-fln")?,
            out_fln: require_val(&values, "out-fln")?,
        },
        "compute-l4-snapshots" => Command::ComputeL4Snapshots {
            abci_state_fln: require_val(&values, "abci-state-fln")?,
            out_fln: require_val(&values, "out-fln")?,
            include_users: flags.contains_key("include-users"),
            include_trigger_orders: flags.contains_key("include-trigger-orders"),
        },
        "change-validator-profile" => {
            let node_ip = match values.get("node-ip") {
                Some(s) => {
                    validate_node_ip(s.as_bytes()).map_err(|e| NodeError::Cli(e.to_string()))?;
                    Some(
                        s.parse::<Ipv4Addr>()
                            .map_err(|_| NodeError::Cli("NodeIpParseError".into()))?,
                    )
                }
                None => None,
            };
            let disable_delegations = match values.get("disable-delegations") {
                Some(s) => Some(parse_bool_validated(s, "disable-delegations")?),
                None => None,
            };
            let commission_bps = match values.get("commission-bps") {
                Some(s) => Some(parse_u64_validated(s, "commission-bps")?),
                None => None,
            };
            Command::ChangeValidatorProfile {
                node_ip,
                description: values.get("description").cloned(),
                disable_delegations,
                commission_bps,
                signer: values.get("signer").cloned(),
            }
        }
        "approve-non-expiring-agent" => Command::ApproveNonExpiringAgent {
            max: false,
        },
        other => return Err(NodeError::Cli(format!("unknown subcommand: {other}"))),
    };

    let chain = validate_chains(&chains)?.into();
    Ok(CliArgs { chain, command })
}

pub const RUN_SWITCHES: &[&str] = &[
    "write-trades",
    "write-fills",
    "write-raw-book-diffs",
    "write-order-statuses",
    "write-misc-events",
    "write-hip3-oracle-updates",
    "write-system-and-core-writer-actions",
    "disable-output-file-buffering",
    "batch-by-block",
    "stream-with-block-info",
    "serve-evm-rpc",
    "serve-info",
];

/// Both name comparisons converge at 0x1631df5. The count uses the
/// matched record's key at +0x78, even for the hidden RPC spelling.
pub fn run_switch(name: &str) -> Option<&'static str> {
    let key = if name == "serve-eth-rpc" {
        "serve-evm-rpc"
    } else {
        name
    };
    RUN_SWITCHES
        .iter()
        .copied()
        .find(|&candidate| candidate == key)
}

type ParsedFlags = (HashMap<String, bool>, HashMap<String, String>);

fn parse_flags(rest: &[&str], subcmd: &str) -> Result<ParsedFlags, NodeError> {
    // The recursive call at 0x1633e56 searches the selected child's records.
    let run = matches!(subcmd, "run-validator" | "run-non-validator");
    let value_names: &[&str] = match subcmd {
        "run-validator" | "run-non-validator" => {
            &["replica-cmds-style", "write-user-clearinghouse-states"]
        }
        "translate-abci-state" => &["in-fln", "out-fln"],
        "send-signed-action" => &["action"],
        "check-reachability" => &["abci-state-fln"],
        "compute-referrer-states" | "compute-l4-snapshots" => &["abci-state-fln", "out-fln"],
        _ => &[],
    };
    let mut missing = None;
    let mut flags = HashMap::new();
    let mut values = HashMap::new();
    let mut repeated = None;
    let mut invalid_style = None;
    let mut i = 0;
    while i < rest.len() {
        let tok = rest[i];
        let Some(key) = tok.strip_prefix("--") else {
            return Err(NodeError::Cli(format!("unexpected positional arg: {tok}")));
        };
        let (name, inline) = key
            .split_once('=')
            .map_or((key, None), |(k, v)| (k, Some(v)));
        if name == "chain" {
            return Err(NodeError::Cli("--chain must precede the subcommand".into()));
        }
        let switch = if run {
            run_switch(name)
        } else if subcmd == "compute-l4-snapshots"
            && matches!(name, "include-users" | "include-trigger-orders")
        {
            Some(name)
        } else {
            None
        };
        if let Some(switch) = switch {
            if flags.insert(switch.to_string(), true).is_some() {
                repeated.get_or_insert(switch);
            }
            i += 1;
        } else if value_names.contains(&name) {
            i += 1;
            let value = match inline {
                Some(value) => value,
                None => {
                    let Some(value) = rest.get(i).filter(|v| !v.starts_with("--")) else {
                        // A lookup error on the next token precedes final validation.
                        missing.get_or_insert(name);
                        continue;
                    };
                    i += 1;
                    *value
                }
            };
            // Unknown long names fail while scanning (0x1631f8d), before
            // the validation walk invokes callbacks or checks repetition.
            if name == "replica-cmds-style" && ReplicaStyle::parse_bytes(value.as_bytes()).is_err()
            {
                invalid_style.get_or_insert(value);
            }
            if flags.insert(name.to_string(), true).is_some() {
                repeated.get_or_insert(name);
            }
            values.insert(name.to_string(), value.to_string());
        } else if subcmd != "change-validator-profile" {
            return Err(NodeError::Cli(format!(
                "Found argument '--{name}' which wasn't expected, or isn't valid in this context"
            )));
        } else if let Some(value) = inline {
            flags.insert(name.to_string(), true);
            values.insert(name.to_string(), value.to_string());
            i += 1;
        } else if let Some(next) = rest.get(i + 1)
            && !next.starts_with("--")
        {
            flags.insert(key.to_string(), true);
            values.insert(key.to_string(), (*next).to_string());
            i += 2;
        } else {
            flags.insert(key.to_string(), true);
            i += 1;
        }
    }
    if let Some(name) = missing {
        return Err(NodeError::Cli(format!("missing value for --{name}")));
    }
    if let Some(value) = invalid_style {
        return Err(NodeError::Cli(format!(
            "Matching variant not found for --replica-cmds-style: {value:?}"
        )));
    }
    if let Some(name) = repeated {
        return Err(NodeError::Cli(format!(
            "The argument '--{name}' was provided more than once, but cannot be used multiple times"
        )));
    }
    Ok((flags, values))
}

fn require_val(values: &HashMap<String, String>, name: &str) -> Result<String, NodeError> {
    values
        .get(name)
        .cloned()
        .ok_or_else(|| NodeError::Cli(format!("missing required option --{name}")))
}

fn parse_u64_validated(s: &str, name: &str) -> Result<u64, NodeError> {
    if !accepts_u64_decimal(s.as_bytes()) {
        return Err(NodeError::Cli(format!("invalid u64 for --{name}: {s}")));
    }
    let digits = s.strip_prefix('+').unwrap_or(s);
    digits
        .parse::<u64>()
        .map_err(|_| NodeError::Cli(format!("invalid u64 for --{name}: {s}")))
}

fn parse_bool_validated(s: &str, name: &str) -> Result<bool, NodeError> {
    if !accepts_lowercase_bool(s.as_bytes()) {
        return Err(NodeError::Cli(format!("invalid bool for --{name}: {s}")));
    }
    Ok(s == "true")
}

/// Format a `ReplicaStyle` back into its canonical node #115 CLI spelling.
pub const fn replica_style_str(style: &ReplicaStyle) -> &'static str {
    match style {
        ReplicaStyle::Actions => "actions",
        ReplicaStyle::ActionsAndResponses => "actions-and-responses",
        ReplicaStyle::RecentActions => "recent-actions",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The binary's CLI table (`.rodata 0x92aca7..0x92adc5`) registers exactly
    /// these 8 subcommands; `serve-eth-rpc` is a hidden alias of the
    /// `--serve-evm-rpc` flag on the run commands (common-settings builder
    /// `0x5658cf4` primary / `0x5658d67` alias), not a subcommand.
    #[test]
    fn parses_all_eight_node115_subcommands() {
        let cases: &[&[&str]] = &[
            &["--chain", "Mainnet", "run-non-validator"],
            &[
                "--chain",
                "Mainnet",
                "translate-abci-state",
                "--in-fln",
                "/tmp/in",
                "--out-fln",
                "/tmp/out",
            ],
            &[
                "--chain",
                "Mainnet",
                "send-signed-action",
                "--action",
                "noop",
            ],
            &[
                "--chain",
                "Mainnet",
                "check-reachability",
                "--abci-state-fln",
                "/tmp/state",
            ],
            &[
                "--chain",
                "Mainnet",
                "compute-referrer-states",
                "--abci-state-fln",
                "/tmp/state",
                "--out-fln",
                "/tmp/out",
            ],
            &[
                "--chain",
                "Mainnet",
                "compute-l4-snapshots",
                "--abci-state-fln",
                "/tmp/state",
                "--out-fln",
                "/tmp/out",
            ],
            &["--chain", "Mainnet", "change-validator-profile"],
            &["--chain", "Mainnet", "approve-non-expiring-agent"],
        ];
        for args in cases {
            assert!(parse_args(args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn rejects_serve_eth_rpc_as_a_subcommand() {
        let err = parse_args(&["--chain", "Mainnet", "serve-eth-rpc"]).unwrap_err();
        assert!(
            err.to_string()
                .contains("unknown subcommand: serve-eth-rpc"),
            "{err}"
        );
    }

    #[test]
    fn serve_eth_rpc_flag_sets_serve_evm_rpc_on_run_non_validator() {
        let args =
            parse_args(&["--chain", "Mainnet", "run-non-validator", "--serve-eth-rpc"]).unwrap();
        assert!(
            matches!(&args.command, Command::RunNonValidator { output } if output.serve_evm_rpc),
            "{args:?}"
        );
        let control =
            parse_args(&["--chain", "Mainnet", "run-non-validator", "--serve-evm-rpc"]).unwrap();
        assert!(
            matches!(&control.command, Command::RunNonValidator { output } if output.serve_evm_rpc),
            "{control:?}"
        );
    }
}
