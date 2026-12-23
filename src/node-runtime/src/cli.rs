//! CLI parsing and validation matching node #115 `node/src/hl_node.rs`
//! (`.rodata` `0x92ab70..0x92ade0`, `node115-cli-validators`, `node115-startup-output`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use node115_base::address_text::parse_address20;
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
    },
    Delegate {
        validator: [u8; 20],
        wei: u64,
        undelegate: bool,
    },
    StakingDeposit {
        wei: u64,
    },
    StakingWithdrawal {
        wei: u64,
    },
    PrintAddress,
    SendSlackAlert {
        msg: String,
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
        abci_state_fln: String,
        node_ip: Option<Ipv4Addr>,
        name: Option<String>,
        description: Option<String>,
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<u64>,
        signer: Option<[u8; 20]>,
    },
    ApproveNonExpiringAgent,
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
            Self::SendSignedAction { action } => Some(expect_action(serde_json::from_str(action))),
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
    /// Top-level `--key`, an `Option<String>` that node #115 hands to its wallet
    /// loader (0x564a410, hl_node.rs:493). Read by 0x564cce0 with `value_of("key")`.
    pub key: Option<String>,
    pub command: Command,
}

/// Parse an argument vector (excluding argv[0]) using node #115's exact CLI flag
/// names, validators (`node115-cli-validators`), and output settings reader
/// (`node115-startup-output`).
pub fn parse_args<S: AsRef<str>>(args: &[S]) -> Result<CliArgs, NodeError> {
    let mut chains = Vec::new();
    let mut interrupted_chain = false;
    let mut key = None;
    let mut subcmd_idx = None;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_ref();
        // 0x1631235 sets trailing mode even with a pending option.
        // The next token bypasses command lookup at 0x1631252. There
        // are no root positionals. At EOF retain the pending check.
        let pending = matches!(tok, "--chain" | "--key");
        let marker = i + usize::from(pending);
        if args.get(marker).is_some_and(|arg| arg.as_ref() == "--") {
            if let Some(arg) = args.get(marker + 1) {
                return Err(unexpected_positional(arg.as_ref()));
            }
            if !pending {
                break;
            }
        }
        // At 0x1631290 an option token bypasses value consumption.
        // Send long lookup misses back to the root scanner, preserving
        // the terminator and local key handling. This
        // command-only API has no help/version action, so those tokens
        // follow the existing top-level flag error path.
        if matches!(tok, "--chain" | "--key")
            && let Some(next) = args.get(i + 1).map(AsRef::as_ref)
            && starts_option_token(next)
            && (!next.starts_with("--")
                || (tok == "--chain"
                    && next != "--"
                    && next != "--key"
                    && !next.starts_with("--key=")))
        {
            // 0x163a239 records a bare occurrence even without a value.
            interrupted_chain |=
                tok == "--chain" && (next == "--chain" || next.starts_with("--chain="));
            i += 1;
            continue;
        }
        if tok == "--chain" {
            let Some(val) = args.get(i + 1).filter(|arg| arg.as_ref() != "--") else {
                if interrupted_chain {
                    return Err(NodeError::Cli("missing subcommand".into()));
                }
                return Err(NodeError::Cli("missing value for --chain".into()));
            };
            chains.push(val.as_ref());
            i += 2;
        } else if tok == "--key" || tok.starts_with("--key=") {
            let value = match tok.strip_prefix("--key=") {
                Some(value) => value,
                None => {
                    i += 1;
                    args.get(i)
                        .map(AsRef::as_ref)
                        .filter(|v| !v.starts_with("--"))
                        .ok_or_else(|| NodeError::Cli("missing value for --key".into()))?
                }
            };
            if key.replace(value.to_owned()).is_some() {
                return Err(NodeError::Cli(
                    "The argument '--key' was provided more than once, but cannot be used multiple times".into(),
                ));
            }
            i += 1;
        } else if let Some(rest) = tok.strip_prefix("--chain=") {
            chains.push(rest);
            i += 1;
        } else if !tok.starts_with('-') {
            subcmd_idx = Some(i);
            break;
        } else {
            if let Some(first) = tok.strip_prefix('-').and_then(|s| s.chars().next())
                && !matches!(first, '-' | 'h' | 'V')
            {
                return Err(NodeError::Cli(unknown_short_reason(first)));
            }
            return Err(NodeError::Cli(format!("unexpected top-level flag: {tok}")));
        }
    }

    // The recursive parser returns child errors at 0x163451b without
    // reaching parent validation (0x16343d1). With a child, leave the
    // required-chain check to validate_chains below.
    if subcmd_idx.is_none() && chains.is_empty() {
        return Err(ChainError::Missing.into());
    }
    let idx = subcmd_idx.ok_or_else(|| NodeError::Cli("missing subcommand".into()))?;
    let subcmd = args[idx].as_ref();
    let rest: Vec<&str> = args[idx + 1..].iter().map(AsRef::as_ref).collect();
    let (mut flags, mut values) = parse_flags(&rest, subcmd)?;
    // Each branch consumes just the options read by 0x5654bf0 and its helpers.
    let command = match subcmd {
        "run-non-validator" | "run-validator" => {
            let output = OutputSettings::read(
                |name| flags.remove(name),
                |name| {
                    values
                        .remove(name)
                        .map(str::as_bytes)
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
            in_fln: require_val(&mut values, "in-fln")?.into(),
            out_fln: require_val(&mut values, "out-fln")?.into(),
        },
        "send-signed-action" => Command::SendSignedAction {
            action: require_val(&mut values, "action")?.into(),
        },
        "delegate" => Command::Delegate {
            validator: parse_address(require_val(&mut values, "validator")?, "validator")?,
            wei: parse_u64_validated(require_val(&mut values, "wei")?, "wei")?,
            undelegate: flags.remove("undelegate"),
        },
        "staking-deposit" => Command::StakingDeposit {
            wei: parse_u64_validated(require_val(&mut values, "wei")?, "wei")?,
        },
        "staking-withdrawal" => Command::StakingWithdrawal {
            wei: parse_u64_validated(require_val(&mut values, "wei")?, "wei")?,
        },
        "print-address" => Command::PrintAddress,
        "send-slack-alert" => Command::SendSlackAlert {
            msg: require_val(&mut values, "msg")?.into(),
        },
        "check-reachability" => Command::CheckReachability {
            abci_state_fln: require_val(&mut values, "abci-state-fln")?.into(),
        },
        "compute-referrer-states" => Command::ComputeReferrerStates {
            abci_state_fln: require_val(&mut values, "abci-state-fln")?.into(),
            out_fln: require_val(&mut values, "out-fln")?.into(),
        },
        "compute-l4-snapshots" => Command::ComputeL4Snapshots {
            abci_state_fln: require_val(&mut values, "abci-state-fln")?.into(),
            out_fln: require_val(&mut values, "out-fln")?.into(),
            include_users: flags.remove("include-users"),
            include_trigger_orders: flags.remove("include-trigger-orders"),
        },
        "change-validator-profile" => {
            let abci_state_fln = require_val(&mut values, "abci-state-fln")?.into();
            let node_ip = match values.remove("node-ip") {
                Some(s) => {
                    validate_node_ip(s.as_bytes()).map_err(|e| NodeError::Cli(e.to_string()))?;
                    Some(
                        s.parse()
                            .map_err(|_| NodeError::Cli("NodeIpParseError".into()))?,
                    )
                }
                None => None,
            };
            Command::ChangeValidatorProfile {
                abci_state_fln,
                node_ip,
                name: values.remove("name").map(str::to_owned),
                description: values.remove("description").map(str::to_owned),
                unjailed: flags.remove("unjailed"),
                disable_delegations: values
                    .remove("disable-delegations")
                    .map(|s| parse_bool_validated(s, "disable-delegations"))
                    .transpose()?,
                commission_bps: values
                    .remove("commission-bps")
                    .map(|s| parse_u64_validated(s, "commission-bps"))
                    .transpose()?,
                signer: values
                    .remove("signer")
                    .map(|s| parse_address(s, "signer"))
                    .transpose()?,
            }
        }
        "approve-non-expiring-agent" => Command::ApproveNonExpiringAgent,
        other => return Err(NodeError::Cli(format!("unknown subcommand: {other}"))),
    };

    if let Some(key) = flags.first().or_else(|| values.keys().next()) {
        return Err(NodeError::Cli(format!(
            "unexpected option for {subcmd}: --{key}"
        )));
    }
    let chain = validate_chains(&chains)?.into();
    // Only supplied values reach the callback before the count at 0x1651a06.
    if interrupted_chain {
        return Err(ChainError::Repeated.into());
    }
    // The hl-node parser rejects this pair while parsing
    // (AuxStreamConfig::validate); without the same check here, callers
    // received run settings whose aux writers assert the identical
    // invariant and panic. Chain errors still come first, as there.
    let conflicting = match &command {
        Command::RunNonValidator { output } | Command::RunValidator { output } => {
            output.conflicting_stream_flags()
        }
        _ => false,
    };
    if conflicting {
        return Err(NodeError::Cli(
            crate::aux::AUX_BATCH_VS_STREAM_CONFLICT_MSG.to_owned(),
        ));
    }
    Ok(CliArgs { chain, key, command })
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

/// For the captured options without AllowLeadingHyphen, a separate
/// token of two or more bytes starting with '-' returns to the scanner.
/// The scanner handles the '--' terminator itself (0x162ce12..0x162ce55).
pub fn starts_option_token(token: &str) -> bool {
    token.len() >= 2 && token.starts_with('-')
}

/// The short lookup formats just the failing character at 0x1630730
/// and passes it to the unknown-argument formatter (0x1673d77).
pub fn unknown_short_reason(first: char) -> String {
    format!("Found argument '-{first}' which wasn't expected, or isn't valid in this context")
}

fn unexpected_positional(token: &str) -> NodeError {
    NodeError::Cli(format!(
        "Found argument '{token}' which wasn't expected, or isn't valid in this context"
    ))
}

type ParsedFlags<'a> = (BTreeSet<&'a str>, BTreeMap<&'a str, &'a str>);

fn parse_flags<'a>(rest: &[&'a str], subcmd: &str) -> Result<ParsedFlags<'a>, NodeError> {
    // The recursive call at 0x1633e56 searches the selected child's records.
    let run = matches!(subcmd, "run-validator" | "run-non-validator");
    // Required values have no #[structopt(long)] in node #115, so clap 2 takes
    // them positionally in this order (RE-012-node115-cli-structopt-derive).
    let positional: &[&str] = match subcmd {
        "translate-abci-state" => &["in-fln", "out-fln"],
        "send-signed-action" => &["action"],
        "check-reachability" | "change-validator-profile" => &["abci-state-fln"],
        "compute-referrer-states" | "compute-l4-snapshots" => &["abci-state-fln", "out-fln"],
        "delegate" => &["validator", "wei"],
        "staking-deposit" | "staking-withdrawal" => &["wei"],
        "send-slack-alert" => &["msg"],
        _ => &[],
    };
    let value_names: &[&str] = match subcmd {
        "run-validator" | "run-non-validator" => {
            &["replica-cmds-style", "write-user-clearinghouse-states"]
        }
        "change-validator-profile" => &[
            "node-ip", "name", "description", "disable-delegations", "commission-bps", "signer",
        ],
        _ => &[],
    };
    let mut interrupted = Vec::new();
    let mut flags = BTreeSet::new();
    let mut values = BTreeMap::new();
    let mut repeated = None;
    let mut invalid_style = None;
    let mut previous_values = Vec::new();
    let mut trailing = false;
    let mut i = 0;
    while i < rest.len() {
        let tok = rest[i];
        // clap 2 reads a lone "-" as a value, not as a short option, and
        // everything after "--" as values.
        if tok == "--" && !trailing {
            trailing = true;
            i += 1;
            continue;
        }
        if trailing || !tok.starts_with('-') || tok == "-" {
            let Some(&name) = positional.iter().find(|name| !values.contains_key(*name)) else {
                return Err(unexpected_positional(tok));
            };
            values.insert(name, tok);
            i += 1;
            continue;
        }
        let Some(key) = tok.strip_prefix("--") else {
            let first = tok[1..].chars().next().expect("lone dash consumed as a value");
            return Err(NodeError::Cli(unknown_short_reason(first)));
        };
        let (name, inline) = key
            .split_once('=')
            .map_or((key, None), |(k, v)| (k, Some(v)));
        if name == "chain" {
            return Err(NodeError::Cli("--chain must precede the subcommand".into()));
        }
        let switch = if run {
            run_switch(name)
        } else if (subcmd == "delegate" && name == "undelegate")
            || (subcmd == "change-validator-profile" && name == "unjailed")
            || subcmd == "compute-l4-snapshots"
            && matches!(name, "include-users" | "include-trigger-orders")
        {
            Some(name)
        } else {
            None
        };
        if let Some(switch) = switch {
            if !flags.insert(switch) {
                repeated.get_or_insert(switch);
            }
            i += 1;
        } else if value_names.contains(&name) {
            i += 1;
            let value = match inline {
                Some(value) => value,
                None => {
                    let Some(value) = rest.get(i).filter(|v| !starts_option_token(v)) else {
                        // A lookup error on the next token precedes final validation.
                        interrupted.push(name);
                        continue;
                    };
                    i += 1;
                    *value
                }
            };
            // Unknown names fail while scanning (0x16307c0, 0x1631f8d), before
            // the validation walk invokes callbacks or checks repetition.
            if name == "replica-cmds-style" && ReplicaStyle::parse_bytes(value.as_bytes()).is_err()
            {
                invalid_style.get_or_insert(value);
            }
            if let Some(previous) = values.insert(name, value) {
                repeated.get_or_insert(name);
                if subcmd == "change-validator-profile" {
                    previous_values.push((name, previous));
                }
            }
        } else {
            return Err(NodeError::Cli(format!(
                "Found argument '--{name}' which wasn't expected, or isn't valid in this context"
            )));
        }
    }
    // Bare options increment the same bucket at 0x163a239. The
    // zero-value check (0x1650c72) reads the whole bucket, while
    // the count check (0x1651a06) follows its value callbacks.
    for name in interrupted {
        if !values.contains_key(name) {
            return Err(NodeError::Cli(format!("missing value for --{name}")));
        }
        repeated.get_or_insert(name);
    }
    if let Some(value) = invalid_style {
        return Err(NodeError::Cli(format!(
            "Matching variant not found for --replica-cmds-style: {value:?}"
        )));
    }
    // The matched option's callback loop (0x1651585, stride 24) runs
    // before its count check (0x1651a06). Single values are converted
    // during command construction. Order across distinct keys is unknown.
    if let Some(name) = repeated {
        for value in previous_values
            .iter()
            .filter_map(|&(key, value)| (key == name).then_some(value))
            .chain(values.get(name).copied())
        {
            match name {
                "commission-bps" => {
                    parse_u64_validated(value, name)?;
                }
                "disable-delegations" => {
                    parse_bool_validated(value, name)?;
                }
                "signer" => {
                    parse_address(value, name)?;
                }
                "node-ip" => {
                    validate_node_ip(value.as_bytes()).map_err(|e| NodeError::Cli(e.into()))?;
                }
                _ => {}
            }
        }
        return Err(NodeError::Cli(format!(
            "The argument '--{name}' was provided more than once, but cannot be used multiple times"
        )));
    }
    // clap 2 checks required arguments before it runs any value validator.
    if let Some(name) = positional.iter().find(|name| !values.contains_key(*name)) {
        return Err(NodeError::Cli(format!("missing required argument <{name}>")));
    }
    Ok((flags, values))
}

fn require_val<'a>(values: &mut BTreeMap<&str, &'a str>, name: &str) -> Result<&'a str, NodeError> {
    values
        .remove(name)
        .ok_or_else(|| NodeError::Cli(format!("missing required argument <{name}>")))
}

fn parse_address(value: &str, name: &str) -> Result<[u8; 20], NodeError> {
    parse_address20(value).map_err(|_| NodeError::Cli(format!("invalid address for --{name}")))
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
    /// these subcommands; `serve-eth-rpc` is a hidden alias of the
    /// `--serve-evm-rpc` flag on the run commands (common-settings builder
    /// `0x5658cf4` primary / `0x5658d67` alias), not a subcommand.
    #[test]
    fn parses_node115_subcommands() {
        let cases: &[&[&str]] = &[
            &["--chain", "Mainnet", "run-non-validator"],
            &[
                "--chain",
                "Mainnet",
                "translate-abci-state",
                "/tmp/in",
                "/tmp/out",
            ],
            &[
                "--chain",
                "Mainnet",
                "send-signed-action",
                "noop",
            ],
            &[
                "--chain",
                "Mainnet",
                "check-reachability",
                "/tmp/state",
            ],
            &[
                "--chain",
                "Mainnet",
                "compute-referrer-states",
                "/tmp/state",
                "/tmp/out",
            ],
            &[
                "--chain",
                "Mainnet",
                "compute-l4-snapshots",
                "/tmp/state",
                "/tmp/out",
            ],
            &["--chain", "Mainnet", "change-validator-profile", "state.rmp"],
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
