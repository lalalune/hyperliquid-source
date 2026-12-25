//! Node #115 CLI command & common-option parser grounded in:
//! - `RE-012-node115-cli-command-factory` (`0x564e1a0..0x56544a9`, 14 subcommands + version `"0.1.0"`)
//! - `RE-012-node115-cli-common-settings` (`0x5656bf0`, 14 common options + `--serve-eth-rpc` alias)
//! - `node115-cli-validators` (`0x56544b0`, `0x56546c0`, `0x56547d0`)
//! - `node115-startup-output` (`OutputSettings`, `ReplicaStyle`)

use std::collections::{BTreeMap, BTreeSet};

use global_constants::ChainName;
use node_runtime::aux::AuxStreamConfig;
use node115_base::address_text::parse_address20;
use node115_cli_validators::{validate_lowercase_bool, validate_u64_decimal, validate_node_ip};
use node115_startup_output::{OutputSettings, ReplicaStyle, StyleError};

#[cfg(unix)]
mod evm_checkpoint;
#[cfg(unix)]
pub use evm_checkpoint::NativeNamedState;

pub const VERSION: &str = "0.1.0";

/// All 14 subcommands declared by the node #115 CLI factory (`0x564e1a0..0x56544a9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Subcommand {
    RunNonValidator,
    RunValidator,
    PrintAddress,
    ApproveNonExpiringAgent,
    TranslateAbciState,
    SendSignedAction,
    Delegate,
    StakingDeposit,
    StakingWithdrawal,
    SendSlackAlert,
    CheckReachability,
    ComputeReferrerStates,
    ComputeL4Snapshots,
    ChangeValidatorProfile,
}

impl Subcommand {
    pub const ALL: [Subcommand; 14] = [
        Subcommand::RunNonValidator,
        Subcommand::RunValidator,
        Subcommand::PrintAddress,
        Subcommand::ApproveNonExpiringAgent,
        Subcommand::TranslateAbciState,
        Subcommand::SendSignedAction,
        Subcommand::Delegate,
        Subcommand::StakingDeposit,
        Subcommand::StakingWithdrawal,
        Subcommand::SendSlackAlert,
        Subcommand::CheckReachability,
        Subcommand::ComputeReferrerStates,
        Subcommand::ComputeL4Snapshots,
        Subcommand::ChangeValidatorProfile,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Subcommand::RunNonValidator => "run-non-validator",
            Subcommand::RunValidator => "run-validator",
            Subcommand::PrintAddress => "print-address",
            Subcommand::ApproveNonExpiringAgent => "approve-non-expiring-agent",
            Subcommand::TranslateAbciState => "translate-abci-state",
            Subcommand::SendSignedAction => "send-signed-action",
            Subcommand::Delegate => "delegate",
            Subcommand::StakingDeposit => "staking-deposit",
            Subcommand::StakingWithdrawal => "staking-withdrawal",
            Subcommand::SendSlackAlert => "send-slack-alert",
            Subcommand::CheckReachability => "check-reachability",
            Subcommand::ComputeReferrerStates => "compute-referrer-states",
            Subcommand::ComputeL4Snapshots => "compute-l4-snapshots",
            Subcommand::ChangeValidatorProfile => "change-validator-profile",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "run-non-validator" => Some(Subcommand::RunNonValidator),
            "run-validator" => Some(Subcommand::RunValidator),
            "print-address" => Some(Subcommand::PrintAddress),
            "approve-non-expiring-agent" => Some(Subcommand::ApproveNonExpiringAgent),
            "translate-abci-state" => Some(Subcommand::TranslateAbciState),
            "send-signed-action" => Some(Subcommand::SendSignedAction),
            "delegate" => Some(Subcommand::Delegate),
            "staking-deposit" => Some(Subcommand::StakingDeposit),
            "staking-withdrawal" => Some(Subcommand::StakingWithdrawal),
            "send-slack-alert" => Some(Subcommand::SendSlackAlert),
            "check-reachability" => Some(Subcommand::CheckReachability),
            "compute-referrer-states" => Some(Subcommand::ComputeReferrerStates),
            "compute-l4-snapshots" => Some(Subcommand::ComputeL4Snapshots),
            "change-validator-profile" => Some(Subcommand::ChangeValidatorProfile),
            _ => None,
        }
    }

    pub const fn uses_common_run_options(self) -> bool {
        matches!(self, Subcommand::RunNonValidator | Subcommand::RunValidator)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CliAction {
    Help,
    CommandHelp(Subcommand),
    Version,
    CommandVersion(Subcommand),
    Command(ParsedCommand),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedCommand {
    pub chain: ChainName,
    /// Top-level `--key` for the wallet loader (node #115, 0x564a410).
    pub key: Option<String>,
    pub subcommand: Subcommand,
    pub flags: BTreeSet<String>,
    pub values: BTreeMap<String, String>,
    pub output_settings: Option<OutputSettings>,
    pub aux_config: Option<AuxStreamConfig>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    MissingSubcommand,
    UnknownSubcommand(String),
    UnknownHelpTarget(String),
    UnknownOption(String),
    RepeatedOption(String),
    MissingOptionValue(String),
    MissingRequiredOption(&'static str),
    /// A required subcommand argument is positional in node #115.
    MissingArgument(&'static str),
    /// A positional value after the last declared one.
    UnexpectedArgument(String),
    InvalidChain(String),
    InvalidU64 { option: &'static str, value: String, reason: &'static str },
    InvalidBool { option: &'static str, value: String, reason: &'static str },
    InvalidNodeIp(String),
    InvalidAddress { option: &'static str, value: String },
    InvalidReplicaStyle(String),
    AuxConfigConflict(String),
}

// Called only after the shared reader rejects the input. The signer keeps
// the reader's error (0x5654b09), including offsets into the decoder slice.
fn signer_rejection(value: &str, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let body = value.strip_prefix("0x").unwrap_or(value);
    let Some(offset) = body.len().checked_sub(40) else {
        return f.write_str("string too short to be Address");
    };
    let Some((padding, suffix)) = body.split_at_checked(offset) else {
        return f.write_str("invalid Address");
    };
    if !padding.bytes().all(|b| b == b'0') {
        return f.write_str("leading characters of Address string must be '0'");
    }

    // 0x150d73c checks again, after stripping the padding. Whitespace
    // consumes a position even though it supplies no nibble.
    let digits = suffix.strip_prefix("0x").unwrap_or(suffix);
    for (index, ch) in digits.char_indices() {
        if !ch.is_ascii_hexdigit() && !matches!(ch, ' ' | '\t' | '\r' | '\n') {
            return write!(f, "Invalid character '{ch}' at position {index}");
        }
    }
    f.write_str("Invalid input length")
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::MissingSubcommand => write!(f, "missing subcommand (try --help)"),
            CliError::UnknownSubcommand(s) => write!(f, "unknown subcommand: {s}"),
            // Positional help lookup uses its own kind-3 diagnostic (0x16371ac).
            CliError::UnknownHelpTarget(target) => write!(
                f,
                "The subcommand '{target}' wasn't recognized\n\nUSAGE:\n\t{} help <subcommands>...\n\nFor more information try --help",
                node_runtime::cli::PROGRAM_NAME
            ),
            CliError::UnknownOption(o) if o.starts_with('-') && !o.starts_with("--") && o.len() > 1 => {
                let first = o[1..].chars().next().expect("nonempty short option");
                f.write_str(&node_runtime::cli::unknown_short_reason(first))
            }
            CliError::UnknownOption(o) => write!(f, "unknown option: {o}"),
            CliError::RepeatedOption(o) => write!(
                f,
                "The argument '--{o}' was provided more than once, but cannot be used multiple times"
            ),
            CliError::MissingOptionValue(o) => write!(f, "missing value for option: --{o}"),
            CliError::MissingRequiredOption(o) => write!(f, "missing required option: --{o}"),
            CliError::MissingArgument(a) => write!(f, "missing required argument: <{a}>"),
            CliError::UnexpectedArgument(a) => {
                write!(f, "Found argument '{a}' which wasn't expected, or isn't valid in this context")
            }
            CliError::InvalidChain(c) => {
                write!(f, "Matching variant not found for --chain: {c:?}")
            }
            CliError::InvalidU64 { option, value, reason }
            | CliError::InvalidBool { option, value, reason } => {
                write!(f, "invalid value {value:?} for --{option}: {reason}")
            }
            // 0x565495d replaces the reader error with variant 0xb3.
            CliError::InvalidAddress { option: "validator", value } => {
                write!(f, "invalid value {value:?} for --validator: Parse CValidator")
            }
            CliError::InvalidAddress { option: "signer", value } => {
                write!(f, "invalid value {value:?} for --signer: ")?;
                signer_rejection(value, f)
            }
            CliError::InvalidAddress { option, value } => {
                write!(f, "invalid address {value:?} for --{option}")
            }
            CliError::InvalidNodeIp(ip) => write!(f, "NodeIpParseError: {ip:?}"),
            CliError::InvalidReplicaStyle(s) => {
                write!(f, "Matching variant not found for --replica-cmds-style: {s:?}")
            }
            CliError::AuxConfigConflict(msg) => write!(f, "aux stream config conflict: {msg}"),
        }
    }
}

const COMMON_VALUES: &[&str] = &[
    "write-user-clearinghouse-states",
    "replica-cmds-style",
    "data-dir",
    "http-bind",
    "loopback-listen",
    "loopback-peers",
    "abci-state",
];

fn flags_for(sub: Subcommand) -> &'static [&'static str] {
    match sub {
        Subcommand::RunNonValidator | Subcommand::RunValidator => node_runtime::cli::RUN_SWITCHES,
        Subcommand::Delegate => &["undelegate"],
        Subcommand::ComputeL4Snapshots => &["include-users", "include-trigger-orders"],
        Subcommand::ChangeValidatorProfile => &["unjailed"],
        _ => &[],
    }
}

fn optional_values_for(sub: Subcommand) -> &'static [&'static str] {
    match sub {
        Subcommand::RunNonValidator | Subcommand::RunValidator => COMMON_VALUES,
        Subcommand::ChangeValidatorProfile => &[
            "node-ip",
            "name",
            "description",
            "disable-delegations",
            "commission-bps",
            "signer",
        ],
        _ => &[],
    }
}

/// Required arguments in declaration order. Node #115 derives them without
/// `#[structopt(long)]`, so clap 2 takes them as positional values
/// (RE-012-node115-cli-structopt-derive). Only flags and optional values are `--long`.
fn required_options_for(sub: Subcommand) -> &'static [&'static str] {
    match sub {
        Subcommand::TranslateAbciState => &["in-fln", "out-fln"],
        Subcommand::SendSignedAction => &["action"],
        Subcommand::Delegate => &["validator", "wei"],
        Subcommand::StakingDeposit | Subcommand::StakingWithdrawal => &["wei"],
        Subcommand::SendSlackAlert => &["msg"],
        Subcommand::CheckReachability => &["abci-state-fln"],
        Subcommand::ComputeReferrerStates | Subcommand::ComputeL4Snapshots => {
            &["abci-state-fln", "out-fln"]
        }
        Subcommand::ChangeValidatorProfile => &["abci-state-fln"],
        _ => &[],
    }
}

// The long flag dispatcher gets only the name before '=' (0x1631b37,
// 0x1631e19). Short display flags return at 0x16304f8 before the
// character loop at 0x16305a4 can inspect the rest of the cluster.
fn display_action(token: &str, sub: Option<Subcommand>) -> Option<CliAction> {
    let name = match token.as_bytes() {
        [b'-', b'-', ..] => token.split_once('=').map_or(token, |(name, _)| name),
        [b'-', b'h', ..] => "-h",
        [b'-', b'V', ..] => "-V",
        _ => return None,
    };
    match name {
        "--help" | "-h" => Some(sub.map_or(CliAction::Help, CliAction::CommandHelp)),
        "--version" | "-V" => Some(sub.map_or(CliAction::Version, CliAction::CommandVersion)),
        _ => None,
    }
}

pub fn parse_args<I, S>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let items: Vec<String> = args.into_iter().map(Into::into).collect();
    if items.is_empty() {
        return Err(CliError::MissingSubcommand);
    }

    let mut idx = 0;
    let mut chains = Vec::new();
    let mut key: Option<String> = None;
    let mut repeated_key = false;
    let mut bare_chain = false;
    let mut bare_key = false;
    let mut subcommand: Option<Subcommand> = None;
    let mut flags = BTreeSet::new();
    let mut values = BTreeMap::new();
    let mut interrupted = Vec::new();
    let mut repeated_flag = None;
    let mut earlier_values = Vec::new();
    let mut trailing = false;

    while idx < items.len() {
        let tok = &items[idx];
        // The root has no positionals. After 0x1631235 sets bit 34,
        // 0x1631252 skips command, help and option dispatch entirely.
        if subcommand.is_none() && tok == "--" {
            if let Some(value) = items.get(idx + 1) {
                return Err(CliError::UnexpectedArgument(value.clone()));
            }
            break;
        }
        if let Some(action) = display_action(tok, subcommand).filter(|_| !trailing) {
            return Ok(action);
        }
        // The recursive command parser owns a separate option table (0x1633e56).
        if subcommand.is_none() && matches!(tok.as_str(), "--chain" | "--key") {
            idx += 1;
            // Pending tag 1 returns to the scanner at 0x1632945. EOF
            // selects root help before either option's value check.
            let Some(next) = items.get(idx) else {
                break;
            };
            if node_runtime::cli::starts_option_token(next) {
                bare_chain |= tok == "--chain";
                bare_key |= tok == "--key";
                continue;
            }
            if tok == "--chain" {
                chains.push(next.as_str());
            } else {
                repeated_key |= key.replace(next.clone()).is_some();
            }
            idx += 1;
            continue;
        }
        if subcommand.is_none()
            && let Some(value) = tok.strip_prefix("--key=")
        {
            repeated_key |= key.replace(value.to_owned()).is_some();
            idx += 1;
            continue;
        }
        if subcommand.is_none()
            && let Some(raw) = tok.strip_prefix("--chain=")
        {
            chains.push(raw);
            idx += 1;
            continue;
        }

        if subcommand.is_none() {
            if tok == "help" {
                return match &items[idx + 1..] {
                    [] => Ok(CliAction::Help),
                    [command] => Subcommand::parse(command)
                        .map(CliAction::CommandHelp)
                        .ok_or_else(|| CliError::UnknownHelpTarget(command.clone())),
                    [first, extra, ..] => {
                        let unknown = if Subcommand::parse(first).is_some() { extra } else { first };
                        Err(CliError::UnknownHelpTarget(unknown.clone()))
                    }
                };
            }
            if tok.starts_with('-') {
                return Err(CliError::UnknownOption(tok.clone()));
            }
            let sub = Subcommand::parse(tok)
                .ok_or_else(|| CliError::UnknownSubcommand(tok.clone()))?;
            subcommand = Some(sub);
            idx += 1;
            continue;
        }

        let sub = subcommand.unwrap();
        // clap 2 reads a lone "-" as a value, not as a short option, and
        // everything after "--" as values.
        if tok == "--" && !trailing {
            trailing = true;
            idx += 1;
            continue;
        }
        if trailing || !tok.starts_with('-') || tok == "-" {
            let next = required_options_for(sub).iter().find(|name| !values.contains_key(**name));
            let Some(name) = next else {
                return Err(CliError::UnexpectedArgument(tok.clone()));
            };
            values.insert((*name).to_string(), tok.clone());
            idx += 1;
            continue;
        }
        let Some(rest) = tok.strip_prefix("--") else {
            return Err(CliError::UnknownOption(tok.clone()));
        };
        let (raw_name, inline_val) = match rest.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (rest, None),
        };
        // Keep local --dry-run outside the twelve captured switches.
        if sub.uses_common_run_options() && raw_name == "dry-run" && inline_val.is_none() {
            flags.insert(raw_name.to_string());
            idx += 1;
            continue;
        }
        let name = if sub.uses_common_run_options() {
            node_runtime::cli::run_switch(raw_name).unwrap_or(raw_name)
        } else {
            raw_name
        };
        if flags_for(sub).contains(&name)
            // INFERRED #115 RE-012-peer-ingress. Local network opt-ins.
            || (cfg!(unix) && sub == Subcommand::RunNonValidator
                && matches!(name, "discover-gossip" | "verify-first-batch") && inline_val.is_none())
        {
            if !flags.insert(name.to_string()) {
                repeated_flag.get_or_insert(name);
            }
            idx += 1;
        } else if optional_values_for(sub).contains(&name)
            // INFERRED #115 RE-012-peer-ingress: local non-validator extension.
            || (cfg!(unix) && sub == Subcommand::RunNonValidator && matches!(name, "observe-gossip" | "sync-gossip" | "verify-gossip" | "verify-batches" | "replay-root" | "bootstrap-gossip" | "tip-digest" | "checkpoint-root" | "gossip-bind" | "gossip-release" | "bootstrap-evm-bytes" | "gossip-state-bytes"))
        {
            let val = match inline_val {
                Some(v) => v,
                None => {
                    idx += 1;
                    // The classifier returns short and long options to the scanner
                    // (0x162ce1d..0x162ce55). Scan errors precede finalization.
                    let Some(next) = items.get(idx) else {
                        interrupted.push(name);
                        break;
                    };
                    // Local run values (--data-dir/--http-bind/--loopback-*)
                    // follow the same pending-value rule as the captured
                    // options: a following switch is not their value, so
                    // `--data-dir --dry-run` reports the missing value
                    // instead of using "--dry-run" as the directory and
                    // dropping the switch. Attached `--data-dir=-x` still
                    // spells a leading-hyphen value.
                    if let Some(action) = display_action(next, subcommand) {
                        return Ok(action);
                    }
                    if node_runtime::cli::starts_option_token(next) {
                        interrupted.push(name);
                        continue;
                    }
                    next.clone()
                }
            };
            // Repeated values are an error for local run options too,
            // not a silent last-wins override of e.g. --data-dir or
            // the --loopback-peers list.
            if let Some(previous) = values.insert(name.to_string(), val) {
                earlier_values.push((name, previous));
            }
            idx += 1;
        } else {
            return Err(CliError::UnknownOption(tok.clone()));
        }
    }

    let sub = subcommand.ok_or(CliError::MissingSubcommand)?;

    // The pending EOF check at 0x164eefb reads this key's entire
    // value vector. Bare occurrences still count at 0x1651a06.
    for &name in &interrupted {
        let local = matches!(name, "data-dir" | "http-bind" | "loopback-listen" | "loopback-peers" | "abci-state")
            // INFERRED #115 RE-012-peer-ingress. Require a value every time.
            || matches!(name, "observe-gossip" | "sync-gossip" | "verify-gossip" | "verify-batches" | "replay-root" | "bootstrap-gossip" | "tip-digest" | "checkpoint-root" | "gossip-bind" | "gossip-release" | "bootstrap-evm-bytes" | "gossip-state-bytes");
        if local || !values.contains_key(name) {
            return Err(CliError::MissingOptionValue(name.to_string()));
        }
    }

    for req in required_options_for(sub) {
        if !values.contains_key(*req) {
            return Err(CliError::MissingArgument(req));
        }
    }

    // 0x1651604 advances through all values before the count check at
    // 0x1651a06. Preserve the first failing callback for the same option.
    // Across keys the target walks hash buckets, so ties remain unresolved.
    let occurrences = |option: &'static str| {
        earlier_values
            .iter()
            .filter_map(move |(name, value)| (*name == option).then_some(value))
            .chain(values.get(option))
    };

    // The factory binds all three wei options and commission-bps to 0x56544b0.
    for option in ["wei", "commission-bps"] {
        for value in occurrences(option) {
            validate_u64_decimal(value.as_bytes()).map_err(|reason| CliError::InvalidU64 {
                option,
                value: value.clone(),
                reason,
            })?;
        }
    }
    for value in occurrences("disable-delegations") {
        validate_lowercase_bool(value.as_bytes()).map_err(|reason| CliError::InvalidBool {
            option: "disable-delegations",
            value: value.clone(),
            reason,
        })?;
    }
    for ip in occurrences("node-ip") {
        if validate_node_ip(ip.as_bytes()).is_err() {
            return Err(CliError::InvalidNodeIp(ip.clone()));
        }
    }

    // Both wrappers (0x5654942, 0x5654ab1) check the tag from 0x150d640.
    // Keep the spelling supplied to clap, including any accepted zero padding.
    for option in ["validator", "signer"] {
        for value in occurrences(option) {
            parse_address20(value).map_err(|_| CliError::InvalidAddress {
                option,
                value: value.clone(),
            })?;
        }
    }

    // The style callback runs for each value before the occurrence limit.
    // A single style is checked by OutputSettings::read below.
    if interrupted.contains(&"replica-cmds-style")
        || earlier_values.iter().any(|(key, _)| *key == "replica-cmds-style")
    {
        for value in occurrences("replica-cmds-style") {
            ReplicaStyle::parse_bytes(value.as_bytes())
                .map_err(|_| CliError::InvalidReplicaStyle(value.clone()))?;
        }
    }

    if let Some(name) = repeated_flag
        .or_else(|| earlier_values.first().map(|&(name, _)| name))
        .or_else(|| interrupted.first().copied())
    {
        return Err(CliError::RepeatedOption(name.to_string()));
    }

    // INFERRED #115 RE-012-peer-ingress. No implicit listener on other launches.
    if values.contains_key("gossip-state-bytes") && !values.contains_key("bootstrap-gossip") && !values.contains_key("verify-gossip") {
        return Err(CliError::MissingRequiredOption("bootstrap-gossip"));
    }
    if values.contains_key("bootstrap-evm-bytes") && !values.contains_key("bootstrap-gossip") {
        return Err(CliError::MissingRequiredOption("bootstrap-gossip"));
    }
    if values.contains_key("verify-batches") && !values.contains_key("verify-gossip") && !values.contains_key("bootstrap-gossip") {
        return Err(CliError::MissingRequiredOption("verify-gossip"));
    }
    if flags.contains("verify-first-batch") || (values.contains_key("verify-batches") && values.contains_key("bootstrap-gossip")) {
        for required in ["bootstrap-gossip", "gossip-release"] {
            if !values.contains_key(required) {
                return Err(CliError::MissingRequiredOption(required));
            }
        }
    }
    if (values.contains_key("gossip-bind") || values.contains_key("gossip-release") || flags.contains("discover-gossip"))
        && !values.contains_key("observe-gossip") && !values.contains_key("sync-gossip") && !values.contains_key("verify-gossip")
        && !values.contains_key("bootstrap-gossip") {
        return Err(CliError::MissingRequiredOption("observe-gossip"));
    }

    if (values.contains_key("tip-digest") || values.contains_key("checkpoint-root") || values.contains_key("replay-root")) && !values.contains_key("verify-gossip") {
        return Err(CliError::MissingRequiredOption("verify-gossip"));
    }

    let output_settings = if sub.uses_common_run_options() {
        let style_default = values
            .get("replica-cmds-style")
            .map(String::as_str)
            .unwrap_or("actions");
        match OutputSettings::read(
            |name| flags.contains(name),
            |name| {
                if name == "replica-cmds-style" {
                    Some(style_default.as_bytes())
                } else {
                    values.get(name).map(String::as_bytes)
                }
            },
        ) {
            Ok(settings) => Some(settings),
            Err(StyleError::Missing | StyleError::Unrecognized) => {
                return Err(CliError::InvalidReplicaStyle(style_default.to_string()));
            }
        }
    } else {
        None
    };

    use node_runtime::cli::{ChainError, validate_chains};
    // A bare occurrence is present but has no value (0x1650c72).
    // A later supply fills the same bucket before the occurrence check.
    if bare_chain && chains.is_empty() {
        return Err(CliError::MissingOptionValue("chain".into()));
    }
    let chain = validate_chains(&chains).map_err(|error| match error {
        ChainError::Missing => CliError::MissingRequiredOption("chain"),
        ChainError::Invalid(value) => CliError::InvalidChain(value.to_string()),
        ChainError::Repeated => CliError::RepeatedOption("chain".to_string()),
    })?;

    // Value callbacks and child results precede the count test at 0x1651a06.
    if bare_chain {
        return Err(CliError::RepeatedOption("chain".into()));
    }

    if bare_key && key.is_none() {
        return Err(CliError::MissingOptionValue("key".into()));
    }
    if repeated_key || bare_key {
        return Err(CliError::RepeatedOption("key".into()));
    }

    let aux_config = output_settings.as_ref().map(AuxStreamConfig::from);
    if let Some(config) = &aux_config {
        config
            .validate()
            .map_err(|e| CliError::AuxConfigConflict(e.to_string()))?;
    }

    Ok(CliAction::Command(ParsedCommand {
        chain,
        key,
        subcommand: sub,
        flags,
        values,
        output_settings,
        aux_config,
    }))
}

pub fn replica_style_label(style: &ReplicaStyle) -> &'static str {
    match style {
        ReplicaStyle::Actions => "actions",
        ReplicaStyle::ActionsAndResponses => "actions-and-responses",
        ReplicaStyle::RecentActions => "recent-actions",
    }
}

pub fn help_text() -> String {
    let mut out = format!(
        "hl-node {VERSION} (independent node #115 workspace reconstruction)\n\
         \n\
         USAGE:\n    hl-node --chain <Local|Sandbox|Testnet|Mainnet> <SUBCOMMAND> [OPTIONS]\n\
         \n\
         SUBCOMMANDS:\n"
    );
    for sub in Subcommand::ALL {
        out.push_str(&format!("    {}\n", sub.as_str()));
    }
    out.push_str(
        "\nCOMMON RUN OPTIONS (run-non-validator / run-validator):\n\
         \x20   --write-trades, --write-fills, --write-raw-book-diffs, --write-order-statuses,\n\
         \x20   --write-misc-events, --write-hip3-oracle-updates, --write-user-clearinghouse-states <VAL>,\n\
         \x20   --write-system-and-core-writer-actions, --disable-output-file-buffering,\n\
         \x20   --batch-by-block, --stream-with-block-info, --serve-evm-rpc (alias --serve-eth-rpc),\n\
         \x20   --serve-info, --replica-cmds-style <actions|recent-actions|actions-and-responses>, --dry-run\n\
         \nLOCAL OPTIONS (not part of node #115):\n\
         \x20   --http-bind <IP:PORT> (serve local state, no live peers), --data-dir <DIR>,\n\
         \x20   --loopback-listen <127.x.x.x>, --loopback-peers <127.x.x.x,...>,\n\
         \x20   --abci-state <FILE.rmp> (start from a #115 state file)\n",
    );
    // INFERRED #115 RE-012-peer-ingress.
    #[cfg(unix)]
    out.push_str(OBSERVE_HELP);
    out
}

// INFERRED #115 RE-012-peer-ingress. This switch is outside the recovered CLI.
#[cfg(unix)]
const OBSERVE_HELP: &str = "    --observe-gossip <status|watch|latest|COUNT|follow> (run-non-validator only, read-only, uses override_gossip_config.json or Testnet defaults)\n    --sync-gossip <BATCHES|follow> --data-dir <DIR> (run-non-validator only, advances a trusted checkpoint after verification)\n    --bootstrap-gossip <NEW_DIR> (request a signed startup checkpoint from Testnet or Mainnet roots)\n    --gossip-state-bytes <N> (bound in-memory greeting bytes for bootstrap or signed directory verification, default 268435456, maximum 4000000000)\n    --bootstrap-evm-bytes <N> (limit charged EVM bytes with --bootstrap-gossip, default 268435456, maximum 99999999999)\n    --verify-first-batch (after --bootstrap-gossip with --gossip-release, check the first live batch without executing it)\n    --replay-root <HEX> (compare the supported in-memory execution subset at the final --verify-gossip batch)\n    --verify-batches <COUNT> (read-only verification from --verify-gossip or after --bootstrap-gossip with --gossip-release)\n    --verify-gossip <FILE.rmp|VERIFIED_DIR> [--tip-digest <HEX>] [--checkpoint-root <HEX>] (verify from a trusted named checkpoint, one batch by default, read-only)\n    --gossip-release <active|INDEX> (check signed release for status, watch or bootstrap, numeric local pin for read-only verification)\n    --discover-gossip (opt in to at most four new peers from configured roots after a failed stream greeting or startup transfer)\n    --gossip-bind <IPv4> (optional return connections from the selected stream peer on 4001 and 4002)\n";

/// Show the option scope that the reconstructed parser accepts for this command.
pub fn command_help_text(sub: Subcommand) -> String {
    use std::fmt::Write;

    let name = sub.as_str();
    let mut out = format!("hl-node {name}\n\nUSAGE:\n    hl-node [GLOBAL OPTIONS] {name}");
    out.push_str(" [OPTIONS]");
    for arg in required_options_for(sub) {
        write!(out, " <{arg}>").unwrap();
    }
    out.push_str("\n\nOPTIONS:\n    -h, --help\n    -V, --version\n");
    for flag in flags_for(sub) {
        writeln!(out, "    --{flag}").unwrap();
    }
    if sub.uses_common_run_options() {
        out.push_str("    --dry-run\n");
    }
    for arg in optional_values_for(sub) {
        writeln!(out, "    --{arg} <VALUE>").unwrap();
    }
    // INFERRED #115 RE-012-peer-ingress.
    #[cfg(unix)]
    if sub == Subcommand::RunNonValidator {
        out.push_str(OBSERVE_HELP);
    }
    if !required_options_for(sub).is_empty() {
        out.push_str("\nARGS:\n");
        for arg in required_options_for(sub) {
            writeln!(out, "    <{arg}>").unwrap();
        }
    }
    out
}

/// Non-validator state at the first listener poll (node #115, 0x2aebdfb).
/// No socket has been opened. Keep the policy alive across that boundary.
#[derive(Debug)]
pub struct NonValidatorStartup {
    chain: node_runtime::Chain,
    artifacts: node_runtime::GossipArtifacts,
}

impl NonValidatorStartup {
    pub fn artifacts(&self) -> &node_runtime::GossipArtifacts {
        &self.artifacts
    }

    pub fn chain(&self) -> node_runtime::Chain {
        self.chain
    }

    pub fn listen_address(&self) -> std::net::SocketAddr {
        // 0x2aebddb initializes both the port selector and poll state to zero.
        node_runtime::NodePort::Gossip.listen_address()
    }
}

impl ParsedCommand {
    /// Project tag 2 through the chain guard and artifact loader. The caller
    /// supplies an authenticated policy when the selected chain requires it.
    pub fn prepare_non_validator(
        &self,
        verified: impl FnOnce(
            node_runtime::Chain,
        ) -> Result<node_runtime::GossipArtifact, node_runtime::NodeError>,
    ) -> Result<Option<NonValidatorStartup>, node_runtime::NodeError> {
        use node_runtime::{Chain, GossipArtifacts, NodeError};

        if self.subcommand != Subcommand::RunNonValidator {
            return Ok(None);
        }
        let chain = Chain::from(self.chain);
        if chain == Chain::Local {
            return Err(NodeError::Config("unsupported chain".into()));
        }
        let artifacts = GossipArtifacts::load(chain, verified)?;
        Ok(Some(NonValidatorStartup { chain, artifacts }))
    }

    /// Mode 2 with local writer effects. The caller supplies the resolved
    /// home, environment and store operations. A later root error can
    /// leave hourly files behind. The caller controls the bind operation.
    #[cfg(unix)]
    pub async fn start_non_validator_with_output<L, F, E, R>(
        self,
        home: &str,
        verified: impl FnOnce(
            node_runtime::Chain,
        ) -> Result<node_runtime::GossipArtifact, node_runtime::NodeError>,
        bind: impl FnOnce(std::net::SocketAddr) -> F,
        setting: impl FnOnce(&std::path::Path) -> Result<Option<bool>, E>,
        visit: impl FnMut(&'static str),
        aws: global_constants::AwsName,
        clock: impl FnMut() -> chrono::NaiveDateTime,
        draw: impl FnMut() -> u32,
        open_rpc: impl FnOnce([u8; 3]) -> R,
        contains_bucket: impl FnOnce(ChainName) -> bool,
    ) -> Result<
        Option<(NonValidatorGossip<L>, node_runtime::aux::AuxOutput<R>)>,
        node_runtime::NodeError,
    >
    where
        F: Future<Output = L>,
    {
        let Some(startup) = self.prepare_non_validator(verified)? else {
            return Ok(None);
        };
        let settings = self.output_settings.expect("run output settings");
        let directory = std::path::Path::new(home).join("hyperliquid_data");
        startup
            .bind_then_resolve(&directory, bind, setting, visit, || {
                // 0x2aebb5c inserts zero at setter +0x18 before the writer flags.
                node_runtime::aux::AuxOutput::open(
                    settings, home, aws, false, clock, draw, open_rpc, contains_bucket,
                )
            })
            .await
            .map(Some)
    }
}

/// Owned inputs for the next stage of mode-2 startup. The artifact
/// policy and selected roots are separate inputs, even on cache hits.
#[cfg(unix)]
pub struct NonValidatorGossip<L> {
    pub listener: L,
    pub artifacts: node_runtime::GossipArtifacts,
    pub gossip: node_runtime::gossip_config::GossipStartup,
}

#[cfg(unix)]
impl NonValidatorStartup {
    /// Project the successful bind route through gossip config selection.
    /// The caller owns retries and supplies the completed listener. This
    /// convenience path assumes an absent alerter override.
    pub async fn bind_and_resolve<L, F>(
        self,
        directory: &std::path::Path,
        bind: impl FnOnce(std::net::SocketAddr) -> F,
    ) -> Result<NonValidatorGossip<L>, node_runtime::NodeError>
    where
        F: Future<Output = L>,
    {
        self.bind_with_time_locks(directory, bind, |_| Ok::<_, ()>(None), |_| {})
            .await
    }

    /// Mode 2 at 0x2aebe8a. Supply the decoded optional setting under
    /// hyperliquid_data and a synchronous visitor for each selected directory.
    /// Neither the listener nor these callbacks require live system access.
    pub async fn bind_with_time_locks<L, F, E>(
        self,
        directory: &std::path::Path,
        bind: impl FnOnce(std::net::SocketAddr) -> F,
        setting: impl FnOnce(&std::path::Path) -> Result<Option<bool>, E>,
        visit: impl FnMut(&'static str),
    ) -> Result<NonValidatorGossip<L>, node_runtime::NodeError>
    where
        F: Future<Output = L>,
    {
        self.bind_then_resolve(directory, bind, setting, visit, || ())
            .await
            .map(|(ready, ())| ready)
    }

    async fn bind_then_resolve<L, F, E, A>(
        self,
        directory: &std::path::Path,
        bind: impl FnOnce(std::net::SocketAddr) -> F,
        setting: impl FnOnce(&std::path::Path) -> Result<Option<bool>, E>,
        mut visit: impl FnMut(&'static str),
        open_output: impl FnOnce() -> A,
    ) -> Result<(NonValidatorGossip<L>, A), node_runtime::NodeError>
    where
        F: Future<Output = L>,
    {
        // 0x2aebe02 suspends on tag 2. Do not consult the override yet.
        let listener = bind(self.listen_address()).await;
        // Both absent and failed reads reach the mode check on Mainnet.
        // Tag 2 suppresses the default there as well (0x5a69f02).
        if let Ok(Some(true)) = setting(&directory.join("spawn_visor_time_lock_alerter")) {
            visit(node_runtime::VISOR_TIME_LOCK_DIR);
            visit(node_runtime::PUBLISHER_VISOR_TIME_LOCK_DIR);
        }
        // 0x2aec025 retains the setter result at +0xb30 across 0x2aec151.
        let output = open_output();
        // The mode-2 arm writes an absent vector at 0x2af06fd. An empty
        // supplied vector would take a different path at 0x5644ffc.
        let gossip =
            node_runtime::gossip_config::GossipStartup::resolve(directory, self.chain, None)?;
        let ready = NonValidatorGossip {
            listener,
            artifacts: self.artifacts,
            gossip,
        };
        Ok((ready, output))
    }
}

#[cfg(unix)]
impl NonValidatorStartup {
    /// Project each enabled alerter through the record handoff at 0x5a6a45d.
    /// Inject already converted candidate names and the bytes returned by
    /// the active-file helper. A failed read of either input leaves the
    /// other live. The receiver substitutes for native thread creation.
    pub async fn bind_with_alerter_inputs<L, F, E, I, B>(
        self,
        directory: &std::path::Path,
        bind: impl FnOnce(std::net::SocketAddr) -> F,
        setting: impl FnOnce(&std::path::Path) -> Result<Option<bool>, E>,
        mut names: impl FnMut(&std::path::Path) -> Option<I>,
        mut active: impl FnMut(&std::path::Path) -> Option<B>,
        mut receive: impl FnMut(node_runtime::firewall::TimeLockInput),
    ) -> Result<NonValidatorGossip<L>, node_runtime::NodeError>
    where
        F: Future<Output = L>,
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
        B: AsRef<[u8]>,
    {
        let chain = self.chain;
        self.bind_with_time_locks(directory, bind, setting, |name| {
            let path = directory.join(name);
            let candidates = names(&path).into_iter().flatten();
            receive(node_runtime::firewall::TimeLockInput::from_candidates(
                chain,
                name == node_runtime::PUBLISHER_VISOR_TIME_LOCK_DIR,
                candidates,
                || active(&path.join("active")),
            ));
        })
        .await
    }
}

#[cfg(unix)]
impl<L> NonValidatorGossip<L> {
    /// Admit a successfully materialized checkpoint. At #115 0x2af4772
    /// the local-state future receives the selected gossip configuration,
    /// even though mode 2 supplied no explicit roots to the selector.
    /// Query and wait are offline boundaries. The plan captures the roots
    /// once, after the freeze check and before any retries.
    pub fn check_checkpoint(
        &self,
        checkpoint: &mut node_runtime::LocalAbciCheckpoint,
        age: std::time::Duration,
        query: impl FnMut(
            std::net::Ipv4Addr,
            std::time::Duration,
        ) -> Result<Option<net_utils::GossipStatus>, node_runtime::NodeError>,
        wait: impl FnMut(std::time::Duration) -> Result<(), node_runtime::NodeError>,
    ) -> Result<node_runtime::LocalStateDecision, node_runtime::NodeError> {
        let config = self.current_config();
        let roots: Vec<_> = config.root_ips().collect();
        let plan = checkpoint.prepare(age, Some(&roots), || {
            unreachable!("mode 2 always supplies a gossip configuration")
        });
        plan.resolve(query, wait)
    }
}

/// Input to the next mode-2 stage, before any catch-up poll. Stale and
/// missing both carry a snapshot independent of the status reply map.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub enum CheckpointHandoff {
    Fresh(node_runtime::LocalAbciCheckpoint),
    Stale(node_runtime::GossipConfigInner),
    Missing(node_runtime::GossipConfigInner),
}

/// The catch-up child holds the original snapshot separately from its
/// shuffled queue. No status results or live override reads enter a refill.
#[cfg(unix)]
pub struct CatchUpPeers<'a> {
    config: &'a node_runtime::GossipConfigInner,
    queue: std::collections::VecDeque<std::net::Ipv4Addr>,
}

#[cfg(unix)]
impl CheckpointHandoff {
    pub fn catch_up_peers(&self) -> Option<CatchUpPeers<'_>> {
        let config = match self {
            Self::Fresh(_) => return None,
            Self::Stale(config) | Self::Missing(config) => config,
        };
        Some(CatchUpPeers {
            config,
            queue: config.root_ips().collect(),
        })
    }
}

#[cfg(unix)]
impl CatchUpPeers<'_> {
    /// INFERRED #115 RE-012-peer-ingress. On the catch-up failure
    /// branch 0x2adba07 selects flagged rows and 0x2adba40 appends
    /// them to the remaining deque. The saved roots stay unchanged.
    /// The caller bounds referral scope before passing decoded rows.
    pub fn append_state_peers(&mut self, entries: Vec<net_utils::PeerEntry>) -> usize {
        if !self.config.try_new_peers {
            return 0;
        }
        let flags: std::collections::BTreeMap<_, _> = entries
            .into_iter()
            .map(|row| (row.ip, row.is_validator))
            .collect();
        let before = self.queue.len();
        self.queue.extend(flags.into_iter().filter_map(|(ip, flag)| flag.then_some(ip)));
        self.queue.len() - before
    }

    /// One selection at 0x2ad7790. Call again only on a retry edge.
    /// Surface an empty snapshot instead of looping on invalid input.
    pub fn select_peer(
        &mut self,
        random_word: impl FnMut() -> u64,
    ) -> Option<(std::net::Ipv4Addr, node_runtime::Chain)> {
        if self.queue.is_empty() {
            self.queue.extend(self.config.root_ips());
        }
        let ip = node_runtime::peer_sync::shuffle_pop_peer(&mut self.queue, random_word)?;
        Some((ip, self.config.chain))
    }
}

/// Mode-2 state request at 0x2ad7ff7. The connector owns I/O and
/// scheduling. Its outer timeout differs from the per-chunk deadline.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatchUpRequest {
    pub peer: std::net::SocketAddrV4,
    pub timeout: std::time::Duration,
    pub greeting: net_utils::gossip::TcpGreeting,
    pub reply_limit: u64,
}

#[cfg(unix)]
impl CatchUpPeers<'_> {
    /// Consume one peer even if the exchange or admission fails. The
    /// caller supplies one decoded reply and the local trust decisions.
    /// Success stops before state decoding and checkpoint storage.
    pub fn request_state(
        &mut self,
        random_word: impl FnMut() -> u64,
        exchange: impl FnOnce(
            CatchUpRequest,
        ) -> Result<net_utils::AbciStreamGreeting, node_runtime::NodeError>,
        quorum: impl FnMut(&node_runtime::StateVote, node_runtime::StateQuorum<'_>) -> bool,
    ) -> Option<Result<node_runtime::connections::AdmittedState, node_runtime::NodeError>> {
        let request = self.next_request(random_word)?;
        Some(exchange(request).and_then(|reply| {
            node_runtime::EvmCheckpointHome::admit_state_reply(reply, quorum)
        }))
    }

    /// One attempt on the selected peer. The exchange returns the reply
    /// and its continuation together. Never reselect a peer for EVM pages.
    /// The reader must enforce each supplied frame and decode limit.
    pub fn restore_state<R, Read>(
        &mut self,
        random_word: impl FnMut() -> u64,
        exchange: impl FnOnce(
            CatchUpRequest,
        ) -> Result<(net_utils::AbciStreamGreeting, Read), node_runtime::NodeError>,
        quorum: impl FnMut(&node_runtime::StateVote, node_runtime::StateQuorum<'_>) -> bool,
        home: &node_runtime::EvmCheckpointHome,
        store: &mut impl node_runtime::EvmCheckpointStore,
        restore: &mut R,
    ) -> Option<Result<node_runtime::RestoredGossipState<R::State>, node_runtime::NodeError>>
    where
        R: node_runtime::GossipStateRestore,
        Read: FnMut(u64) -> Result<net_utils::EvmKvsMsg, String>,
    {
        let stream = self.admitted_stream(random_word, exchange, quorum)?;
        Some(stream.and_then(|(admitted, read)| {
            home.restore_admitted(admitted, read, self.config.chain, store, restore)
        }))
    }

    fn next_request(&mut self, random_word: impl FnMut() -> u64) -> Option<CatchUpRequest> {
        use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
        use node_runtime::{EvmCheckpointHome, NodePort};

        let (ip, _) = self.select_peer(random_word)?;
        // 0x2af4ce0 and 0x2af4ce9 supply (1, 0) regardless of the
        // split_client_blocks setting used by the live stream.
        Some(CatchUpRequest {
            peer: std::net::SocketAddrV4::new(ip, NodePort::Gossip.port()),
            timeout: std::time::Duration::from_secs(60),
            greeting: TcpGreeting {
                send_abci: true,
                broadcast_group: BroadcastGroup::Default,
                id: TcpId::Live,
            },
            reply_limit: EvmCheckpointHome::STATE_GREETING_LIMIT,
        })
    }
}

#[cfg(unix)]
impl<L> NonValidatorGossip<L> {
    fn current_config(&self) -> &node_runtime::GossipConfigInner {
        use node_runtime::gossip_config::GossipStartup;
        match &self.gossip {
            GossipStartup::Fixed(config) => config,
            GossipStartup::Override(file) => file.current(),
        }
    }

    /// None is the decoded missing outcome (H+3), including lookup misses.
    /// The caller supplies the chain byte separately from the restored
    /// checkpoint fields. A failed chain assertion becomes an offline error.
    pub fn select_checkpoint(
        &self,
        restored: Option<(node_runtime::Chain, node_runtime::LocalAbciCheckpoint)>,
        age: std::time::Duration,
        query: impl FnMut(
            std::net::Ipv4Addr,
            std::time::Duration,
        ) -> Result<Option<net_utils::GossipStatus>, node_runtime::NodeError>,
        wait: impl FnMut(std::time::Duration) -> Result<(), node_runtime::NodeError>,
    ) -> Result<CheckpointHandoff, node_runtime::NodeError> {
        use node_runtime::LocalStateDecision::*;
        let Some((chain, mut state)) = restored else {
            return Ok(CheckpointHandoff::Missing(self.current_config().clone()));
        };
        match self.check_checkpoint(&mut state, age, query, wait)? {
            // 0x2af4a67 bypasses the catch-up child. Only this arm has a
            // restored state to compare at 0x2af5265 or 0x2af536c.
            UseLocal if chain != self.current_config().chain => Err(node_runtime::NodeError::Chain),
            UseLocal => Ok(CheckpointHandoff::Fresh(state)),
            // 0x2af49c9 reloads the configuration even for a vector result.
            StaleTooFarBehind | StaleHardfork => {
                Ok(CheckpointHandoff::Stale(self.current_config().clone()))
            }
            InitializeForUpgrade => unreachable!("requires validator addresses"),
            InsufficientRpcStatuses => unreachable!("resolve retries insufficient rounds"),
        }
    }
}
