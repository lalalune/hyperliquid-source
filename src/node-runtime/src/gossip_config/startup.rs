//! Root source selection at #115 0x5644fd0..0x5645ffb. The IPv4 words
//! below are static reconstruction data. Resolution does not contact peers.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use net_utils::GossipStatus;

use super::{GossipConfigInner, GossipConfigReloader, OVERRIDE_GOSSIP_CONFIG_FILENAME};
use crate::{Chain, LocalStateDecision, LocalStatusPlan, NodeError};

/// Only a selected regular file carries a reload timestamp.
#[derive(Clone, Debug)]
pub enum GossipStartup {
    Fixed(GossipConfigInner),
    Override(GossipConfigReloader),
}

impl GossipStartup {
    /// The niche at 0x5644ff1 distinguishes absent roots from a supplied
    /// vector. In particular, an explicit empty vector must fail admission.
    pub fn resolve(
        directory: &Path,
        chain: Chain,
        explicit: Option<Vec<Ipv4Addr>>,
    ) -> Result<Self, NodeError> {
        let roots = if let Some(roots) = explicit {
            roots
        } else if let Some(file) = GossipConfigReloader::from_startup_override(directory, chain)? {
            return Ok(Self::Override(file));
        } else {
            // Signed chain jump entries at 0x9287b4. The stores at 0x5645b34
            // and 0x5645b65 place IPv4 octets in x86 memory order.
            match chain {
                Chain::Local | Chain::Mainnet => {
                    return Err(NodeError::MissingConfigFln(
                        OVERRIDE_GOSSIP_CONFIG_FILENAME.into(),
                    ));
                }
                Chain::Sandbox => vec![Ipv4Addr::from(0x7eeb5f36u32.to_le_bytes())],
                Chain::Testnet => vec![
                    Ipv4Addr::from(0xca85e70du32.to_le_bytes()),
                    Ipv4Addr::from(0xa5a0f936u32.to_le_bytes()),
                ],
            }
        };
        GossipConfigInner::default_for_chain(chain, roots).map(Self::Fixed)
    }

    /// Project a prepared checkpoint through join's root selection.
    /// Upgrade skips this startup call. Local state supplies a fresh
    /// validator list even when the plan required no status queries.
    pub fn resolve_join(
        chain: Chain,
        plan: &LocalStatusPlan,
        query: impl FnMut(Ipv4Addr, Duration) -> Result<Option<GossipStatus>, NodeError>,
        wait: impl FnMut(Duration) -> Result<(), NodeError>,
        checkpoint_validators: impl FnOnce() -> Vec<Ipv4Addr>,
    ) -> Result<Option<Self>, NodeError> {
        let roots = match plan.resolve(query, wait)? {
            // H selects 0x2b41e22, bypassing the startup child.
            LocalStateDecision::InitializeForUpgrade => return Ok(None),
            // Both 0x2addf79 and 0x2ade2a8 produce H+1 for 0x2b421f4.
            LocalStateDecision::UseLocal => checkpoint_validators(),
            // 0x2add838 copies the full input vector, including failed peers.
            LocalStateDecision::StaleTooFarBehind | LocalStateDecision::StaleHardfork => {
                let LocalStatusPlan::Query { peers, .. } = plan else {
                    unreachable!("only a status query can reject the checkpoint")
                };
                peers.clone()
            }
            LocalStateDecision::InsufficientRpcStatuses => {
                unreachable!("resolve retries this round")
            }
        };
        GossipConfigInner::default_for_chain(chain, roots).map(|inner| Some(Self::Fixed(inner)))
    }

    /// run-validator's file load, #115 0x5644c40 (`gossip_config.rs:113`).
    /// Mode 1 reaches it after startup (0x2af1310, 0x2cbc9e5) and stores the
    /// result without a test. The roots are absent, so the file is selected.
    /// A missing or undecodable file therefore does not stop the node. It
    /// warns and continues with an empty watcher on the override file.
    ///
    /// # Errors
    /// Only the two assertions of the loader: a file for another chain
    /// (`assert_eq!` at `gossip_config.rs:86:13`) or with no roots
    /// (`gossip_config.rs:87:13`). #115 panics on both.
    #[cfg(unix)]
    pub fn for_validator(directory: &Path, chain: Chain) -> Result<ValidatorGossip, NodeError> {
        let err = match Self::resolve(directory, chain, None) {
            Ok(startup) => {
                return Ok(ValidatorGossip {
                    startup,
                    reports: Vec::new(),
                });
            }
            Err(err @ NodeError::Config(_)) => return Err(err),
            Err(err) => err,
        };
        let mut reports = Vec::new();
        if let NodeError::InvalidConfigFln { fln, err } = &err {
            // Template 0x43f557, printed before tag 0x41 is returned.
            reports.push(StartupReport::Error(limited(format_args!(
                "failed to load gossip config file at {fln}: {err}"
            ))));
        }
        // 0x5644d7f..0x5644df3, NodeError Display 0x564ad60.
        reports.push(StartupReport::Warn(limited(format_args!(
            "using default gossip config: {err}"
        ))));
        let path = if directory == Path::new(".") {
            OVERRIDE_GOSSIP_CONFIG_FILENAME.into()
        } else {
            directory.join(OVERRIDE_GOSSIP_CONFIG_FILENAME)
        };
        let reloader = GossipConfigReloader::validator_fallback(chain, path, |error| {
            // 0x43dc01 at base/src/file_mod_time_tracker.rs:119:17. The
            // tracker formats its own error, without the NodeError wrapper.
            let cause = match error {
                NodeError::InvalidConfigFln { err, .. } => err.clone(),
                other => other.to_string(),
            };
            reports.push(StartupReport::Log(limited(format_args!(
                "could not load file, using default value. Error: {cause}"
            ))));
        });
        Ok(ValidatorGossip {
            startup: Self::Override(reloader),
            reports,
        })
    }

    /// The run entry rejects Local at 0x2aeaf90 before reaching the root
    /// selector. Dry-run file inspection can still call resolve directly.
    pub fn for_non_validator(
        directory: &Path,
        chain: Chain,
        explicit: Option<Vec<Ipv4Addr>>,
    ) -> Self {
        if chain == Chain::Local {
            panic!("unsupported chain");
        }
        match Self::resolve(directory, chain, explicit) {
            Ok(config) => config,
            Err(NodeError::Config(message)) => panic!("{message}"),
            Err(err) => non_validator_gossip_error(err),
        }
    }
}

/// The gossip configuration run-validator continues with, and the lines
/// #115 writes on the way. A fallback is always a watched override file.
#[derive(Clone, Debug)]
pub struct ValidatorGossip {
    pub startup: GossipStartup,
    pub reports: Vec<StartupReport>,
}

/// One diagnostic, without the time and program fields of its template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupReport {
    /// `"{} ERROR >>> {} @@ {}\n\n"` (0x43aaa0) from the loader.
    Error(String),
    /// `"{} WARN >>> {} @@ {}\n\n"` (0x43460d) from 0x5644c40.
    Warn(String),
    /// Passed to the log sink 0x150b310, whose output format is not mapped.
    Log(String),
}

impl StartupReport {
    pub fn message(&self) -> &str {
        match self {
            Self::Error(text) | Self::Warn(text) | Self::Log(text) => text,
        }
    }
}

/// The three messages go through the 10,000-byte limiter (adapter 0x582a220).
fn limited(message: std::fmt::Arguments<'_>) -> String {
    node115_base::limited_display::LimitedDisplay(message).to_string()
}

#[cold]
#[inline(never)]
fn non_validator_gossip_error(err: NodeError) -> ! {
    panic!("error loading gossip config for non-validator: {err}")
}
