//! Fallback of node/src/gossip_config.rs:113, read from node #115 `0x5644c40`. MIT.
use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use base::{Chain, File, FileModTimeTracker, LimitedDisplay, NodeError};
use chrono::format::{DelayedFormat, StrftimeItems};
use parking_lot::RwLock;

const OVERRIDE_GOSSIP_CONFIG_FILENAME: &str = "override_gossip_config.json";

/// 0x48 bytes. Only what its drop frees is read from the target; names are guesses.
#[derive(Default)]
pub struct GossipConfig {
    pub limit: Option<u64>,
    pub roots: Vec<u32>,
    pub peers: BTreeSet<u32>,
    pub flags: [bool; 4],
}

impl From<String> for GossipConfig {
    fn from(text: String) -> Self {
        Self { limit: Some(text.len() as u64), ..Self::default() }
    }
}

/// Dropped by `0x56378d0`: tag 0 holds the lock and tracker, any other tag a fixed config.
pub enum ReloadableGossipConfig {
    Tracked(RwLock<FileModTimeTracker<GossipConfig>>),
    Fixed(GossipConfig),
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

#[inline(never)]
pub fn load_or_default(chain: Chain) -> Arc<ReloadableGossipConfig> {
    crate::loader::load(chain, None).unwrap_or_else(|err: NodeError| {
        warn!("using default gossip config: {err}");
        let file = File { path: OVERRIDE_GOSSIP_CONFIG_FILENAME.to_string(), required: false };
        let config = ReloadableGossipConfig::Tracked(RwLock::new(FileModTimeTracker::new(file, &chain)));
        Arc::new(config)
    })
}

/// A second user of the drop in this unit, as the loader is in the target.
#[inline(never)]
pub fn release(config: ReloadableGossipConfig) {
    std::hint::black_box(&config);
}
