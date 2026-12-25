//! Startup loader and fallback of node/src/gossip_config.rs, read from node #115 `0x5644fd0` and `0x5644c40`. MIT.
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::ops::Deref;
use std::sync::{Arc, LazyLock};

use base::{is_file, Chain, File, FileModTimeTracker, LimitedDisplay, NodeError};
use chrono::format::{DelayedFormat, StrftimeItems};
use parking_lot::{RwLock, RwLockReadGuard};

const OVERRIDE_GOSSIP_CONFIG_FILENAME: &str = "override_gossip_config.json";

#[derive(Debug)]
pub enum RootNodeIp {
    Ip(Ipv4Addr),
}

/// 0x48 bytes. Field names are the strings of the target's decoder.
#[derive(Debug)]
pub struct GossipConfigInner {
    pub root_node_ips: Vec<RootNodeIp>,
    pub try_new_peers: bool,
    pub chain: Chain,
    pub reserved_peer_ips: BTreeSet<Ipv4Addr>,
    pub n_gossip_peers: Option<usize>,
    pub split_client_blocks: bool,
}

impl GossipConfigInner {
    fn new(root_node_ips: Vec<RootNodeIp>, chain: Chain) -> Self {
        Self { root_node_ips, try_new_peers: true, chain, reserved_peer_ips: BTreeSet::new(), n_gossip_peers: None, split_client_blocks: false }
    }
}

impl From<String> for GossipConfigInner {
    fn from(text: String) -> Self {
        Self { n_gossip_peers: Some(text.len()), ..Self::new(Vec::new(), Chain::Local) }
    }
}
impl Default for GossipConfigInner {
    fn default() -> Self {
        Self::new(Vec::new(), Chain::Local)
    }
}

/// Dropped by `0x56378d0`: tag 0 holds the lock and tracker, any other tag a fixed config.
pub enum ReloadableGossipConfig {
    Tracked(RwLock<FileModTimeTracker<GossipConfigInner>>),
    Fixed(GossipConfigInner),
}

/// Built by `0x5646000`, dereferenced by `0x565c340`.
pub enum GossipConfigGuard<'a> {
    Tracked(RwLockReadGuard<'a, FileModTimeTracker<GossipConfigInner>>),
    Fixed(&'a GossipConfigInner),
}

impl ReloadableGossipConfig {
    pub fn read(&self) -> GossipConfigGuard<'_> {
        match self {
            Self::Tracked(tracker) => GossipConfigGuard::Tracked(tracker.read()),
            Self::Fixed(config) => GossipConfigGuard::Fixed(config),
        }
    }
}

impl Deref for GossipConfigGuard<'_> {
    type Target = GossipConfigInner;
    fn deref(&self) -> &GossipConfigInner {
        match self {
            Self::Tracked(tracker) => tracker.value(),
            Self::Fixed(config) => config,
        }
    }
}

static PROGRAM: LazyLock<String> = LazyLock::new(|| std::env::args().next().unwrap_or_default());

/// The target keeps the clock result apart from the formatted time, so one call returns the latter.
fn now() -> DelayedFormat<StrftimeItems<'static>> {
    chrono::Utc::now().naive_utc().format("%Y-%m-%dT%H:%M:%S%.3fZ")
}

macro_rules! warn {
    ($($t:tt)*) => {
        println!("{} WARN >>> {} @@ {}\n", now(), PROGRAM.as_str(), LimitedDisplay(format_args!($($t)*)))
    };
}
macro_rules! error {
    ($($t:tt)*) => {
        println!("{} ERROR >>> {} @@ {}\n", now(), PROGRAM.as_str(), LimitedDisplay(format_args!($($t)*)))
    };
}

fn override_fln() -> String {
    OVERRIDE_GOSSIP_CONFIG_FILENAME.to_string()
}

impl ReloadableGossipConfig {
    #[inline(never)]
    pub fn load(chain: Chain, root_node_ips: Option<Vec<RootNodeIp>>) -> Result<Arc<Self>, NodeError> {
        let res = if root_node_ips.is_none() && is_file(&override_fln()) {
            let tracker = FileModTimeTracker::load(File { path: override_fln(), required: true }).map_err(|err| {
                error!("failed to load gossip config file at {}: {err}", override_fln());
                NodeError::InvalidConfigFln { fln: override_fln(), err: err.to_string() }
            })?;
            Self::Tracked(RwLock::new(tracker))
        } else {
            match root_node_ips {
                Some(root_node_ips) => Self::Fixed(GossipConfigInner::new(root_node_ips, chain)),
                None => {
                    let root_node_ips = match chain {
                        Chain::Local => return Err(NodeError::MissingConfigFln(override_fln())),
                        Chain::Sandbox => vec![RootNodeIp::Ip(Ipv4Addr::new(54, 95, 235, 126))],
                        Chain::Testnet => vec![
                            RootNodeIp::Ip(Ipv4Addr::new(13, 231, 133, 202)),
                            RootNodeIp::Ip(Ipv4Addr::new(54, 249, 160, 165)),
                        ],
                        Chain::Mainnet => return Err(NodeError::MissingConfigFln(override_fln())),
                    };
                    Self::Fixed(GossipConfigInner::new(root_node_ips, chain))
                }
            }
        };
        assert_eq!(chain, res.read().chain);
        assert!(!res.read().root_node_ips.is_empty());
        warn!("using gossip config ({}): {:?}", override_fln(), *res.read());
        return Ok(Arc::new(res));
    }

    #[inline(never)]
    pub fn load_or_default(chain: Chain) -> Arc<Self> {
        Self::load(chain, None).unwrap_or_else(|err: NodeError| {
            warn!("using default gossip config: {err}");
            let file = File { path: OVERRIDE_GOSSIP_CONFIG_FILENAME.to_string(), required: false };
            let config = Self::Tracked(RwLock::new(FileModTimeTracker::new(file, &chain)));
            Arc::new(config)
        })
    }
}
