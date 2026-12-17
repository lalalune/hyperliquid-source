#![forbid(unsafe_code)]

use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};

use hl_node::cli::{
    CliAction, CliError, Subcommand, command_help_text, help_text, parse_args, replica_style_label,
};
use hl_node::engine::NodeEngine;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer};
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
                    if let Some(bind_raw) = cmd.values.get("http-bind") {
                        let bind_addr: SocketAddr = match bind_raw.parse() {
                            Ok(addr) => addr,
                            Err(err) => {
                                eprintln!("error: invalid --http-bind {bind_raw:?}: {err}");
                                return ExitCode::from(2);
                            }
                        };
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
                            Ok(None) | Ok(Some(_)) => {}
                            Err(NodeError::MissingConfigFln(_))
                                if cmd.subcommand == Subcommand::RunNonValidator => {}
                            Err(err) => {
                                eprintln!("error: gossip configuration failed: {err}");
                                return ExitCode::from(4);
                            }
                        }
                        let data_dir = cmd
                            .values
                            .get("data-dir")
                            .map(String::as_str)
                            .unwrap_or("hl/data");
                        let engine = match NodeEngine::open_or_restore(cmd.chain, Path::new(data_dir)) {
                            Ok(eng) => eng,
                            Err(err) => {
                                eprintln!("error: checkpoint restore failed: {err}");
                                return ExitCode::from(4);
                            }
                        };
                        let height = engine.latest_height();
                        let root_hex = engine.abci_state_root_hex();
                        let shared = Arc::new(RwLock::new(engine));
                        let server = match LocalHttpServer::start(
                            Arc::clone(&shared),
                            HttpServerConfig {
                                bind_addr,
                                serve_info: settings.serve_info,
                                serve_evm_rpc: settings.serve_evm_rpc,
                            },
                        ) {
                            Ok(srv) => srv,
                            Err(err) => {
                                eprintln!("error: failed to bind HTTP server on {bind_addr}: {err}");
                                return ExitCode::from(4);
                            }
                        };
                        let actual_addr = server.local_addr();
                        println!(
                            "hl-node {} serving: bind={} chain={} subcommand={} height={} abci_root={} serve_info={} serve_evm_rpc={} subsystems={}",
                            hl_node::cli::VERSION,
                            actual_addr,
                            health.chain,
                            cmd.subcommand.as_str(),
                            height,
                            root_hex,
                            settings.serve_info,
                            settings.serve_evm_rpc,
                            health.linked_subsystems.len(),
                        );
                        let _ = std::io::stdout().flush();
                        server.wait_until_shutdown();
                        let eng = shared.read().expect("engine read lock on shutdown");
                        if let Err(err) = eng.persist_checkpoint() {
                            eprintln!("error: failed to persist checkpoint on shutdown: {err}");
                            return ExitCode::from(4);
                        }
                        println!(
                            "hl-node {} shutdown complete: height={} abci_root={}",
                            hl_node::cli::VERSION,
                            eng.latest_height(),
                            eng.abci_state_root_hex(),
                        );
                        return ExitCode::SUCCESS;
                    }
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
                        "hl-node: parsed {} for chain={} ({} linked subsystems); pass --dry-run or --http-bind <addr> for offline execution (live P2P/sync loop disabled)",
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
                    match NodeEngine::open_or_restore(cmd.chain, Path::new(path)) {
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
                    match NodeEngine::open_or_restore(cmd.chain, Path::new(in_fln)) {
                        Ok(eng) => {
                            let summary = eng.state_summary_json();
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
