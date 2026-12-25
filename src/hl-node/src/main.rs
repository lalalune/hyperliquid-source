#![forbid(unsafe_code)]

// INFERRED #115 RE-012-peer-ingress. Explicit modes outside the captured CLI.
#[cfg(unix)]
mod observe;

use std::path::Path;
use std::process::ExitCode;

use hl_node::cli::{
    CliAction, CliError, ParsedCommand, Subcommand, command_help_text, help_text, parse_args, replica_style_label,
};
use hl_node::engine::NodeEngine;
#[cfg(unix)]
use hl_node::loopback_sync::parse_loopback_ips;
#[cfg(unix)]
use hl_node::offline::OfflineNode;
use hl_node::wiring::workspace_health;
use info_api::response::L4SnapshotOptions;
use node_runtime::cli::{NODE115_BUILD_STAMP, PROGRAM_NAME};
#[cfg(unix)]
use node_runtime::{
    GossipConfigReloader, NodeError,
    gossip_config::{GossipStartup, StartupReport},
};

/// Node #115 reaches exactly the six `_rjem_` functions that this allocator calls through `.got` slots, such as
/// `_rjem_malloc` at `0x6355830` through `0x64df480`.
#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args(args) {
        Ok(CliAction::Help) => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        Ok(CliAction::CommandHelp(sub)) => {
            print!("{}", command_help_text(sub));
            ExitCode::SUCCESS
        }
        Ok(CliAction::Version) => {
            println!("{PROGRAM_NAME} {NODE115_BUILD_STAMP}");
            ExitCode::SUCCESS
        }
        Ok(CliAction::CommandVersion(sub)) => {
            println!("{PROGRAM_NAME}-{} {}", sub.as_str(), hl_node::cli::VERSION);
            ExitCode::SUCCESS
        }
        Ok(CliAction::Command(cmd)) => {
            let mut wallet = None;
            if cmd.subcommand == Subcommand::RunValidator {
                // The validator-only block of the #115 startup pollers runs
                // before the startup future loads the gossip configuration
                // (hl_node.rs:444..453, RE-012-i3927-poller-mode-partition).
                let settings = cmd.output_settings.as_ref().expect("run output settings");
                let (address, _) = hl_node::validator_config::validator_startup(
                    cmd.chain,
                    hl_node::validator_config::WriteFlags::from_settings(settings),
                    &global_constants::STATIC_CONFIG.cham_dir,
                );
                wallet = Some(address);
            }
            let health = workspace_health(cmd.chain);
            // INFERRED #115 RE-012-peer-ingress. Only the explicit sync mode
            // can publish batches verified against a local checkpoint.
            #[cfg(unix)]
            if ["observe-gossip", "sync-gossip", "verify-gossip", "bootstrap-gossip"]
                .iter().any(|key| cmd.values.contains_key(*key)) {
                return observe::run(&cmd);
            }
            if cmd.subcommand.uses_common_run_options() && cmd.flags.contains("dry-run") {
                let settings = cmd.output_settings.as_ref().expect("run output settings");
                #[cfg(unix)]
                if let Err(code) = load_gossip(&cmd) {
                    return code;
                }
                if let Some(dir) = cmd.values.get("data-dir") {
                    // A dry run only reports height/root: inspect() reads the
                    // checkpoint without changing data_dir, unlike
                    // open_or_restore(), which creates the checkpoint dir,
                    // recovers interrupted publishes, and resets the live
                    // EVM store under a possibly running node.
                    match NodeEngine::inspect(cmd.chain, Path::new(dir)) {
                        Ok(eng) => {
                            println!(
                                "hl-node {} dry-run ok: chain={} subcommand={} replica_style={} serve_evm_rpc={} serve_info={} subsystems={} height={} abci_root={}",
                                hl_node::cli::VERSION,
                                health.chain,
                                cmd.subcommand.as_str(),
                                replica_style_label(&settings.replica_style),
                                settings.serve_evm_rpc,
                                settings.serve_info,
                                health.linked_subsystems.len(),
                                eng.latest_height(),
                                eng.abci_state_root_hex(),
                            );
                            return ExitCode::SUCCESS;
                        }
                        Err(err) => {
                            eprintln!("error: checkpoint restore failed: {err}");
                            return ExitCode::from(4);
                        }
                    }
                }
                println!(
                    "hl-node {} dry-run ok: chain={} subcommand={} replica_style={} serve_evm_rpc={} serve_info={} subsystems={}",
                    hl_node::cli::VERSION,
                    health.chain,
                    cmd.subcommand.as_str(),
                    replica_style_label(&settings.replica_style),
                    settings.serve_evm_rpc,
                    settings.serve_info,
                    health.linked_subsystems.len(),
                );
                return ExitCode::SUCCESS;
            }
            #[cfg(unix)]
            if cmd.subcommand.uses_common_run_options()
                && let Some(bind) = cmd.values.get("http-bind")
            {
                return run_offline(&cmd, bind, wallet);
            }
            match cmd.subcommand {
                Subcommand::RunNonValidator | Subcommand::RunValidator => {
                    // Ordinary launch only. Offline inspection and HTTP have
                    // their own options and do not drive native startup.
                    match cmd.prepare_non_validator(|_| {
                        Err(node_runtime::NodeError::Config(
                            "verified node artifact required (offline)".into(),
                        ))
                    }) {
                        Err(err) => {
                            eprintln!("error: non-validator startup failed: {err}");
                            return ExitCode::from(4);
                        }
                        Ok(Some(startup)) => {
                            eprintln!(
                                "hl-node: {} gossip listener {} disabled (offline)",
                                startup.chain().as_str(),
                                startup.listen_address()
                            );
                            return ExitCode::from(3);
                        }
                        Ok(None) => {}
                    }
                    eprintln!(
                        "hl-node: parsed {} for chain={} ({} linked subsystems); live peer networking is disabled; pass --dry-run, or --http-bind <IP:PORT> to serve local state",
                        cmd.subcommand.as_str(),
                        health.chain,
                        health.linked_subsystems.len(),
                    );
                    ExitCode::from(3)
                }
                Subcommand::CheckReachability => {
                    let path = cmd
                        .values
                        .get("abci-state-fln")
                        .expect("required abci-state-fln");
                    if Path::new(path).is_file() {
                        // A #115 state file rather than a local data directory.
                        use hl_node::abci_state_file::ReachabilityReport;
                        return match hl_node::abci_state_file::check_reachability(Path::new(path)) {
                            Ok(ReachabilityReport::Complete {
                                chain,
                                height,
                                round,
                                abci_root_hex,
                                evm_source,
                                ..
                            }) => {
                                println!(
                                    // INFERRED #115 RE-012-peer-ingress. A local reduction supplies no network attestation.
                                    "hl-node {} check-reachability ok: chain={chain} height={height} round={round} extended_inputs=59/59 locus_inputs=16/16 evm_lt_hashes={} abci_root={abci_root_hex} network_root_verified=false",
                                    hl_node::cli::VERSION,
                                    evm_source.as_str(),
                                );
                                ExitCode::SUCCESS
                            }
                            Ok(ReachabilityReport::MissingEvmLtHashes { summary, .. }) => {
                                println!("hl-node {} check-reachability: {summary}", hl_node::cli::VERSION);
                                eprintln!(
                                    "error: check-reachability: slot 31 (hyper_evm) requires paired lt_hashes.json or EvmState RocksDB; reachability was not checked"
                                );
                                ExitCode::from(4)
                            }
                            Ok(ReachabilityReport::Incomplete { summary }) => {
                                println!("hl-node {} check-reachability: {summary}", hl_node::cli::VERSION);
                                eprintln!(
                                    "error: check-reachability: the #115 Exchange value codecs are not reconstructed; reachability was not checked"
                                );
                                ExitCode::from(4)
                            }
                            Err(err) => {
                                eprintln!("error: check-reachability failed: {err}");
                                ExitCode::from(4)
                            }
                        };
                    }
                    if !Path::new(path).is_dir() {
                        // inspect() builds a genesis engine when no checkpoint
                        // directory exists, so a missing input would otherwise
                        // report a fabricated height-0 state as reachable.
                        eprintln!(
                            "error: check-reachability failed: {path}: no such state file or data directory"
                        );
                        return ExitCode::from(4);
                    }
                    // INFERRED #115 RE-012-peer-ingress. Check saved sync state
                    // against the same signed version, without opening a writer.
                    #[cfg(unix)]
                    let inspection = hl_node::loopback_sync::ingress::CheckpointSync::inspect(
                        cmd.chain, Path::new(path),
                    );
                    #[cfg(not(unix))]
                    let inspection = NodeEngine::inspect(cmd.chain, Path::new(path));
                    match inspection {
                        Ok(eng) => {
                            println!(
                                "hl-node {} check-reachability ok: chain={} height={} round={} committed_round={} evm_kvs={} abci_root={}",
                                hl_node::cli::VERSION,
                                health.chain,
                                eng.latest_height(),
                                eng.latest_round(),
                                eng.committed_round(),
                                eng.evm_kv_count(),
                                eng.abci_state_root_hex(),
                            );
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("error: check-reachability failed: {err}");
                            ExitCode::from(4)
                        }
                    }
                }
                Subcommand::TranslateAbciState => {
                    let in_fln = cmd.values.get("in-fln").expect("required in-fln");
                    let out_fln = cmd.values.get("out-fln").expect("required out-fln");
                    if Path::new(in_fln).is_file() {
                        // Complete canonical #115 `.rmp` state file translation;
                        // invalid/incomplete/non-rmp files fail closed without writing output.
                        return match hl_node::abci_state_file::translate(Path::new(in_fln)) {
                            Ok((meta, summary)) => {
                                if let Err(err) = std::fs::write(out_fln, summary) {
                                    eprintln!("error: failed writing {out_fln}: {err}");
                                    return ExitCode::from(4);
                                }
                                println!(
                                    "hl-node {} translate-abci-state ok: chain={} height={} out={out_fln}",
                                    hl_node::cli::VERSION,
                                    meta.chain,
                                    meta.height,
                                );
                                ExitCode::SUCCESS
                            }
                            Err(err) => {
                                eprintln!("error: translate-abci-state failed: {err}");
                                ExitCode::from(4)
                            }
                        };
                    }
                    if !Path::new(in_fln).is_dir() {
                        // A missing path is not a local data directory;
                        // inspect() would silently substitute a genesis engine.
                        eprintln!(
                            "error: translate-abci-state failed: {in_fln}: not a local data directory"
                        );
                        return ExitCode::from(4);
                    }
                    match NodeEngine::inspect(cmd.chain, Path::new(in_fln)) {
                        Ok(eng) => {
                            let summary = if eng.is_from_state_file() && out_fln.ends_with(".rmp") {
                                match hl_node::state_start::write_state(&eng, Path::new(in_fln)) {
                                    Ok(bytes) => bytes,
                                    Err(err) => {
                                        eprintln!("error: translate-abci-state failed: {err}");
                                        return ExitCode::from(4);
                                    }
                                }
                            } else {
                                eng.state_summary_json().into_bytes()
                            };
                            if let Err(err) = std::fs::write(out_fln, summary) {
                                eprintln!("error: failed writing {out_fln}: {err}");
                                return ExitCode::from(4);
                            }
                            println!(
                                "hl-node {} translate-abci-state ok: chain={} height={} out={}",
                                hl_node::cli::VERSION,
                                health.chain,
                                eng.latest_height(),
                                out_fln,
                            );
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("error: translate-abci-state failed: {err}");
                            ExitCode::from(4)
                        }
                    }
                }
                Subcommand::ComputeL4Snapshots => {
                    let path = cmd.values.get("abci-state-fln").expect("required abci-state-fln");
                    let out = cmd.values.get("out-fln").expect("required out-fln");
                    if !Path::new(path).is_dir() {
                        // As above: do not write an empty genesis snapshot
                        // for a missing input or an unread state file.
                        eprintln!(
                            "error: compute-l4-snapshots failed: {path}: not a local data directory"
                        );
                        return ExitCode::from(4);
                    }
                    let options = L4SnapshotOptions {
                        include_users: cmd.flags.contains("include-users"),
                        include_trigger_orders: cmd.flags.contains("include-trigger-orders"),
                    };
                    let written = NodeEngine::inspect(cmd.chain, Path::new(path))
                        .map_err(|err| err.to_string())
                        .and_then(|eng| {
                            hl_node::l4_snapshot::save(&eng, &options, out)?;
                            Ok(eng.latest_height())
                        });
                    match written {
                        Ok(height) => {
                            println!(
                                "hl-node {} compute-l4-snapshots ok: chain={} height={height} out={out}",
                                hl_node::cli::VERSION,
                                health.chain,
                            );
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("error: compute-l4-snapshots failed: {err}");
                            ExitCode::from(4)
                        }
                    }
                }
                Subcommand::ComputeReferrerStates => {
                    let path = cmd.values.get("abci-state-fln").expect("required abci-state-fln");
                    let out = cmd.values.get("out-fln").expect("required out-fln");
                    if !Path::new(path).is_dir() {
                        // As above: no genesis snapshot for a missing input.
                        eprintln!(
                            "error: compute-referrer-states failed: {path}: not a local data directory"
                        );
                        return ExitCode::from(4);
                    }
                    let made = NodeEngine::inspect(cmd.chain, Path::new(path))
                        .map_err(|err| err.to_string())
                        .and_then(|eng| {
                            eng.save_referrer_states(out)?;
                            Ok(eng.latest_height())
                        });
                    match made {
                        Ok(height) => {
                            println!(
                                "hl-node {} compute-referrer-states ok: chain={} height={height} out={out}",
                                hl_node::cli::VERSION,
                                health.chain,
                            );
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("error: compute-referrer-states failed: {err}");
                            ExitCode::from(4)
                        }
                    }
                }
                Subcommand::PrintAddress => {
                    hl_node::wallet::print_address(cmd.key.as_deref());
                    ExitCode::SUCCESS
                }
                Subcommand::SendSignedAction => {
                    use hl_node::send_signed;
                    let action = cmd.values.get("action").expect("required action");
                    let chain = send_signed::selector(cmd.chain);
                    match send_signed::run(cmd.key.as_deref(), action, chain) {
                        Ok(line) | Err(line) => eprintln!("{line}"),
                    }
                    ExitCode::from(3)
                }
                sub @ (Subcommand::Delegate | Subcommand::StakingDeposit | Subcommand::StakingWithdrawal) => {
                    use hl_node::user_signed_cli;
                    let command = user_signed_cli::from_values(sub, &cmd.values, &cmd.flags)
                        .expect("validated staking arguments");
                    let chain = hl_node::send_signed::selector(cmd.chain);
                    eprintln!("{}", user_signed_cli::run(cmd.key.as_deref(), command, chain));
                    ExitCode::from(3)
                }
                Subcommand::ApproveNonExpiringAgent => {
                    use hl_node::approve_agent;
                    let outcome = approve_agent::run(cmd.key.as_deref(), hl_node::send_signed::selector(cmd.chain));
                    eprintln!("{}", outcome.stop_line);
                    let time = chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ");
                    let program = hl_node::wallet::program_label();
                    print!("{}", approve_agent::publisher_lines(time, program, &outcome.secret, outcome.agent));
                    ExitCode::from(3)
                }
                Subcommand::ChangeValidatorProfile => {
                    use hl_node::change_validator_profile;
                    let change = change_validator_profile::from_values(&cmd.values, &cmd.flags)
                        .expect("validated change-validator-profile arguments");
                    let chain = hl_node::send_signed::selector(cmd.chain);
                    match change_validator_profile::run(cmd.key.as_deref(), &change, chain) {
                        Ok(line) => {
                            eprintln!("{line}");
                            ExitCode::from(3)
                        }
                        Err(line) => {
                            eprintln!("{line}");
                            ExitCode::from(4)
                        }
                    }
                }
                Subcommand::SendSlackAlert => {
                    use hl_node::send_slack_alert;
                    let msg = cmd.values.get("msg").expect("required msg");
                    match send_slack_alert::run(
                        cmd.chain,
                        &global_constants::STATIC_CONFIG.cham_dir,
                        msg,
                        send_slack_alert::read_regular,
                        |path, bytes| {
                            // The writers prepare the tracker's parent first
                            // (inlined ensure_dirs, 0x1504f40/0x1504660), then
                            // 0x15024a0 stages below the configured base.
                            use node115_db::db_home::publish::{Staging, ensure_dirs, run_discarding};
                            let path = std::path::Path::new(path);
                            ensure_dirs(path)?;
                            Staging::new(global_constants::STATIC_CONFIG.cham_dir.as_str())
                                .write_bytes_to_file(bytes, path, &mut run_discarding)
                        },
                        std::thread::sleep,
                    ) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(send_slack_alert::Failure::Panicked { location, error }) => {
                            // The case runs on the main thread, whose OS id is the pid.
                            let thread = std::thread::current();
                            match send_slack_alert::panic_report(
                                location,
                                &error,
                                thread.name().unwrap_or("<unnamed>"),
                                u64::from(std::process::id()),
                                std::env::var("RUST_BACKTRACE").ok().as_deref(),
                                std::env::var("RUST_LIB_BACKTRACE").ok().as_deref(),
                            ) {
                                // lang_start_internal's catch: `mov ebx, 0x65` at 0x5c99f92.
                                Ok(text) => {
                                    eprint!("{text}");
                                    ExitCode::from(101)
                                }
                                Err(line) => {
                                    eprintln!("{line}");
                                    ExitCode::from(4)
                                }
                            }
                        }
                        Err(send_slack_alert::Failure::Refused(line)) => {
                            eprintln!("{line}");
                            ExitCode::from(4)
                        }
                    }
                }
            }
        }
        Err(CliError::MissingSubcommand) => {
            eprint!("{}", help_text());
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

/// Resolve and report the gossip configuration. Only an override file can
/// change later, so only that reloader is returned.
#[cfg(unix)]
fn load_gossip(cmd: &ParsedCommand) -> Result<Option<GossipConfigReloader>, ExitCode> {
    let non_validator = cmd.subcommand == Subcommand::RunNonValidator;
    // A serving node keeps the first line of stdout for its bound address.
    let dry_run = cmd.flags.contains("dry-run");
    let report = |line: String| if dry_run { println!("{line}") } else { eprintln!("{line}") };
    let gossip = if non_validator {
        GossipStartup::resolve(Path::new("."), cmd.chain.into(), None).map(Some)
    } else {
        // run-validator loads through #115 0x5644c40: a missing or bad file
        // warns and leaves an empty watcher (RE-012-i3927-validator-gossip-fallback).
        GossipStartup::for_validator(Path::new("."), cmd.chain.into()).map(|gossip| {
            for line in &gossip.reports {
                let level = match line {
                    StartupReport::Error(_) => "ERROR",
                    StartupReport::Warn(_) => "WARN",
                    StartupReport::Log(_) => "LOG",
                };
                eprintln!("gossip {level}: {}", line.message());
            }
            Some(gossip.startup)
        })
    };
    match gossip {
        Ok(None) => Ok(None),
        Ok(Some(GossipStartup::Override(config))) => {
            let current = config.current();
            report(format!(
                "gossip override loaded: chain={} roots={} reserved={}",
                current.chain.as_str(),
                current.root_node_ips.len(),
                current.reserved_peer_ips.len()
            ));
            Ok(Some(config))
        }
        Ok(Some(GossipStartup::Fixed(config))) => {
            report(format!("gossip built-in roots={}", config.root_node_ips.len()));
            Ok(None)
        }
        // Local runs have no peer connection requirement.
        Err(err @ NodeError::MissingConfigFln(_)) if non_validator => {
            let mode = if dry_run { "dry-run" } else { "offline" };
            eprintln!("{mode}: {err}");
            Ok(None)
        }
        Err(err) => {
            eprintln!("error: gossip configuration failed: {err}");
            Err(ExitCode::from(4))
        }
    }
}

#[cfg(unix)]
fn run_offline(cmd: &ParsedCommand, bind: &str, signer: Option<[u8; 20]>) -> ExitCode {
    let bind_addr = match bind.parse() {
        Ok(addr) => addr,
        Err(error) => {
            eprintln!("error: invalid --http-bind {bind:?}: {error}");
            return ExitCode::from(2);
        }
    };
    let loopback = |option| cmd.values.get(option).map(|text| parse_loopback_ips(text)).transpose();
    let (listen, loopback_peers) = match (loopback("loopback-listen"), loopback("loopback-peers")) {
        (Ok(listen), Ok(peers)) => (listen.unwrap_or_default(), peers.unwrap_or_default()),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("error: {error}");
            return ExitCode::from(2);
        }
    };
    if listen.len() > 1 {
        eprintln!("error: --loopback-listen takes one address");
        return ExitCode::from(2);
    }
    let gossip_override = match load_gossip(cmd) {
        Ok(config) => config,
        Err(code) => return code,
    };
    let settings = cmd.output_settings.as_ref().expect("run output settings");
    let node = OfflineNode {
        chain: cmd.chain,
        subcommand: cmd.subcommand.as_str(),
        signer,
        data_dir: cmd.values.get("data-dir").map_or("hl/data", String::as_str).into(),
        abci_state: cmd.values.get("abci-state").map(Into::into),
        bind_addr,
        serve_info: settings.serve_info,
        serve_evm_rpc: settings.serve_evm_rpc,
        gossip_override,
        loopback_listen: listen.first().copied(),
        loopback_peers,
    };
    match node.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(4)
        }
    }
}
