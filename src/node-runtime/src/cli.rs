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

impl Chain {
    pub fn parse(s: &str) -> Result<Self, NodeError> {
        match s {
            "Local" => Ok(Self::Local),
            "Sandbox" => Ok(Self::Sandbox),
            "Testnet" => Ok(Self::Testnet),
            "Mainnet" => Ok(Self::Mainnet),
            other => Err(NodeError::Cli(format!("unknown chain: {other}"))),
        }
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
/// Both run modes accept the hidden `--serve-eth-rpc` alias for `--serve-evm-rpc`.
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
    pub command: Command,
}

/// Parse an argument vector (excluding argv[0]) using node #115's exact CLI flag
/// names, validators (`node115-cli-validators`), and output settings reader
/// (`node115-startup-output`).
pub fn parse_args<S: AsRef<str>>(args: &[S]) -> Result<CliArgs, NodeError> {
    let mut chain = None;
    let mut subcmd_idx = None;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_ref();
        if tok == "--chain" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| NodeError::Cli("missing value for --chain".into()))?;
            chain = Some(Chain::parse(val.as_ref())?);
            i += 2;
        } else if let Some(rest) = tok.strip_prefix("--chain=") {
            chain = Some(Chain::parse(rest)?);
            i += 1;
        } else if !tok.starts_with('-') {
            subcmd_idx = Some(i);
            break;
        } else {
            return Err(NodeError::Cli(format!("unexpected top-level flag: {tok}")));
        }
    }

    let chain = chain.ok_or_else(|| NodeError::Cli("The chain is required".into()))?;
    let idx = subcmd_idx.ok_or_else(|| NodeError::Cli("missing subcommand".into()))?;
    let subcmd = args[idx].as_ref();
    let rest: Vec<&str> = args[idx + 1..].iter().map(AsRef::as_ref).collect();
    let (mut flags, mut values) = parse_flags(&rest)?;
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
    Ok(CliArgs { chain, command })
}

type ParsedFlags<'a> = (BTreeSet<&'a str>, BTreeMap<&'a str, &'a str>);

fn parse_flags<'a>(rest: &[&'a str]) -> Result<ParsedFlags<'a>, NodeError> {
    let mut flags = BTreeSet::new();
    let mut values = BTreeMap::new();
    let mut tokens = rest.iter().copied().peekable();
    while let Some(tok) = tokens.next() {
        let Some(option) = tok.strip_prefix("--") else {
            return Err(NodeError::Cli(format!("unexpected positional arg: {tok}")));
        };
        let (key, inline) = option
            .split_once('=')
            .map_or((option, None), |(k, v)| (k, Some(v)));
        match key {
            "chain" => return Err(NodeError::Cli("--chain must precede the subcommand".into())),
            "replica-cmds-style"
            | "write-user-clearinghouse-states"
            | "in-fln"
            | "out-fln"
            | "abci-state-fln"
            | "action"
            | "validator"
            | "wei"
            | "msg"
            | "node-ip"
            | "name"
            | "description"
            | "disable-delegations"
            | "commission-bps"
            | "signer" => {
                let value = inline
                    .or_else(|| tokens.next_if(|s| !s.starts_with("--")))
                    .ok_or_else(|| NodeError::Cli(format!("missing value for --{key}")))?;
                values.insert(key, value);
            }
            _ => {
                // The seven writer switches inspect presence even with an attached suffix.
                if (inline.is_some() && !key.starts_with("write-"))
                    || tokens.peek().is_some_and(|s| !s.starts_with("--"))
                {
                    return Err(NodeError::Cli(format!("--{key} does not take a value")));
                }
                flags.insert(if key == "serve-eth-rpc" {
                    "serve-evm-rpc"
                } else {
                    key
                });
            }
        }
    }
    Ok((flags, values))
}

fn require_val<'a>(values: &mut BTreeMap<&str, &'a str>, name: &str) -> Result<&'a str, NodeError> {
    values
        .remove(name)
        .ok_or_else(|| NodeError::Cli(format!("missing required option --{name}")))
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
