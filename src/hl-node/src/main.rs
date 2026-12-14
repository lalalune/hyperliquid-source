#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

use hl_node::cli::{
    CliAction, CliError, Subcommand, command_help_text, help_text, parse_args, replica_style_label,
};
use hl_node::engine::NodeEngine;
use hl_node::wiring::workspace_health;
use node_runtime::cli::{NODE115_BUILD_STAMP, PROGRAM_NAME};
#[cfg(unix)]
use node_runtime::{GossipConfigReloader, NodeError, gossip_config::GossipStartup};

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
            let health = workspace_health(cmd.chain);
            if cmd.subcommand.uses_common_run_options() && cmd.flags.contains("dry-run") {
                let settings = cmd.output_settings.as_ref().expect("run output settings");
                #[cfg(unix)]
                let gossip = if cmd.subcommand == Subcommand::RunNonValidator {
                    GossipStartup::resolve(Path::new("."), cmd.chain.into(), None).map(Some)
                } else {
                    GossipConfigReloader::from_startup_override(Path::new("."), cmd.chain.into())
                        .map(|file| file.map(GossipStartup::Override))
                };
                #[cfg(unix)]
                match gossip {
                    Ok(None) => {}
                    Ok(Some(GossipStartup::Override(config))) => {
                        let current = config.current();
                        println!(
                            "gossip override loaded: chain={} roots={} reserved={}",
                            current.chain.as_str(),
                            current.root_node_ips.len(),
                            current.reserved_peer_ips.len()
                        );
                    }
                    Ok(Some(GossipStartup::Fixed(config))) => {
                        println!("gossip built-in roots={}", config.root_node_ips.len());
                    }
                    // Offline workspace checks have no peer connection requirement.
                    Err(err @ NodeError::MissingConfigFln(_))
                        if cmd.subcommand == Subcommand::RunNonValidator =>
                    {
                        eprintln!("dry-run: {err}");
                    }
                    Err(err) => {
                        eprintln!("error: gossip configuration failed: {err}");
                        return ExitCode::from(4);
                    }
                }
                if let Some(dir) = cmd.values.get("data-dir") {
                    match NodeEngine::open_or_restore(cmd.chain, Path::new(dir)) {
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
            match cmd.subcommand {
                Subcommand::RunNonValidator | Subcommand::RunValidator => {
                    eprintln!(
                        "hl-node: parsed {} for chain={} ({} linked subsystems); live P2P/sync loop requires --dry-run offline mode until node-runtime/exchange/evm loops finish wiring",
                        cmd.subcommand.as_str(),
                        health.chain,
                        health.linked_subsystems.len(),
                    );
                    ExitCode::from(3)
                }
                other => {
                    eprintln!(
                        "hl-node: validated arguments for {} (chain={}); offline execution only — live network/signing actions are disabled",
                        other.as_str(),
                        health.chain,
                    );
                    ExitCode::from(3)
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
