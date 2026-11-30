//! Gossip configuration and hot-reload gating matching node #115
//! `node/src/gossip_config.rs` (`.rodata 0x92a77b..0x92a878`, `node115-gossip-reload`).

use std::net::Ipv4Addr;
#[cfg(unix)]
use std::{fs, os::unix::fs::MetadataExt, path::Path};

use crate::cli::Chain;
use crate::error::NodeError;

mod file;
pub use file::{GossipConfigFile, RootNodeIp};

/// Override config filename observed at `.rodata 0x92a85b`.
pub const OVERRIDE_GOSSIP_CONFIG_FILENAME: &str = "override_gossip_config.json";

/// Configuration fields recovered from `.rodata 0x92a793..0x92a80a` (`GossipConfigInner`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipConfigInner {
    pub root_node_ips: Vec<Ipv4Addr>,
    pub try_new_peers: bool,
    pub chain: Chain,
    pub reserved_peer_ips: Vec<Ipv4Addr>,
    pub n_gossip_peers: usize,
    pub split_client_blocks: bool,
    pub slow_abci_engine_read_increment: u64,
}

impl GossipConfigInner {
    /// Validate invariants enforced in `node/src/gossip_config.rs`
    /// (`assertion failed: !res.read().root_node_ips.is_empty()` at `0x92a75d`).
    pub fn validate(&self) -> Result<(), NodeError> {
        if self.root_node_ips.is_empty() {
            return Err(NodeError::Config(
                "assertion failed: !res.read().root_node_ips.is_empty()".into(),
            ));
        }
        Ok(())
    }

    pub fn default_for_chain(
        chain: Chain,
        root_node_ips: Vec<Ipv4Addr>,
    ) -> Result<Self, NodeError> {
        let cfg = Self {
            root_node_ips,
            try_new_peers: true,
            chain,
            reserved_peer_ips: Vec::new(),
            n_gossip_peers: 8,
            split_client_blocks: false,
            slow_abci_engine_read_increment: 1,
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Raw metadata comparison matching `src/node115-gossip-reload/lib.rs`:
/// strict lexicographic comparison with a signed first dword. File metadata
/// supplies a packed date, seconds within the day, and a zero fractional word.
pub fn metadata_gate_opens(new: [u32; 3], cached: [u32; 3]) -> bool {
    let normalize = |v: [u32; 3]| (v[0] as i32, v[1], v[2]);
    normalize(new) > normalize(cached)
}

#[cfg(unix)]
fn file_mtime_stamp(seconds: i64, nanos: i64) -> Option<[u32; 3]> {
    // The producer rejects out-of-range nanoseconds and accepts only elapsed
    // seconds in 0..=u32::MAX. Negative raw fields fall outside these bounds.
    let time = node115_base::time::split_unix_day_seconds(seconds as u64, nanos as u64).ok()?;
    Some([time.packed_date, time.secs_of_day, 0])
}

#[cfg(unix)]
fn metadata_stamp(path: &Path, metadata: &fs::Metadata) -> Result<[u32; 3], NodeError> {
    file_mtime_stamp(metadata.mtime(), metadata.mtime_nsec()).ok_or_else(|| {
        NodeError::Config(format!("invalid modification time for {}", path.display()))
    })
}

/// Hot-reloadable gossip config holder gated by node #115's metadata stamp check.
#[derive(Clone, Debug)]
pub struct GossipConfigReloader {
    current: GossipConfigInner,
    cached_stamp: [u32; 3],
}

impl GossipConfigReloader {
    pub fn new(initial: GossipConfigInner, initial_stamp: [u32; 3]) -> Result<Self, NodeError> {
        initial.validate()?;
        Ok(Self {
            current: initial,
            cached_stamp: initial_stamp,
        })
    }

    pub fn current(&self) -> &GossipConfigInner {
        &self.current
    }

    pub fn cached_stamp(&self) -> [u32; 3] {
        self.cached_stamp
    }

    /// Load the regular override file from the working directory when no roots were supplied.
    #[cfg(unix)]
    pub fn from_startup_override(
        directory: &Path,
        chain: Chain,
    ) -> Result<Option<Self>, NodeError> {
        let path = directory.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
        let Ok(metadata) = fs::metadata(&path) else {
            return Ok(None);
        };
        if !metadata.is_file() {
            return Ok(None);
        }
        let stamp = metadata_stamp(&path, &metadata)?;
        let file = GossipConfigFile::read_resolved(&path)?;
        if file.chain != chain {
            return Err(NodeError::Config(format!(
                "{} specifies chain {}, expected {}",
                path.display(),
                file.chain.as_str(),
                chain.as_str()
            )));
        }
        Self::new(file.into_runtime()?, stamp).map(Some)
    }

    /// Apply `candidate` only if `metadata_gate_opens(stamp, cached_stamp)` is true
    /// and `candidate.validate()` succeeds. Returns `Ok(true)` if reloaded.
    pub fn try_reload(
        &mut self,
        stamp: [u32; 3],
        candidate: GossipConfigInner,
    ) -> Result<bool, NodeError> {
        self.try_reload_with(stamp, || Ok(candidate))
    }

    /// Check the file's modification time before reading its configuration.
    /// A failed load leaves the last accepted stamp available for a retry.
    #[cfg(unix)]
    pub fn try_reload_from_path(
        &mut self,
        path: &Path,
        load: impl FnOnce(&Path) -> Result<GossipConfigInner, NodeError>,
    ) -> Result<bool, NodeError> {
        let metadata = fs::metadata(path)
            .map_err(|err| NodeError::Config(format!("metadata for {}: {err}", path.display())))?;
        let stamp = metadata_stamp(path, &metadata)?;
        self.try_reload_with(stamp, || load(path))
    }

    /// Reload the native gossip configuration file, including its extension-selected decoder.
    #[cfg(unix)]
    pub fn try_reload_file(&mut self, path: &Path) -> Result<bool, NodeError> {
        let path = file::resolve_path(path);
        self.try_reload_from_path(&path, |resolved| {
            GossipConfigFile::read_resolved(resolved)?.into_runtime()
        })
    }

    fn try_reload_with(
        &mut self,
        stamp: [u32; 3],
        load: impl FnOnce() -> Result<GossipConfigInner, NodeError>,
    ) -> Result<bool, NodeError> {
        if !metadata_gate_opens(stamp, self.cached_stamp) {
            return Ok(false);
        }
        let candidate = load()?;
        candidate.validate()?;
        self.current = candidate;
        self.cached_stamp = stamp;
        Ok(true)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::file_mtime_stamp;

    #[test]
    fn file_stamp_matches_node115_projection_boundaries() {
        for (secs, nanos, expected) in [
            (0, 0, Some([0xf6401a, 0, 0])),
            (86_399, 999_999_999, Some([0xf6401a, 86_399, 0])),
            (86_400, 1, Some([0xf6402a, 0, 0])),
            (951_782_400, 1, Some([0xfa03c4, 0, 0])),
            (i64::from(u32::MAX), 0, Some([0x107426b, 23_295, 0])),
            (i64::from(u32::MAX) + 1, 0, None),
            (-1, 999_999_999, None),
            (0, -1, None),
            (0, 1_000_000_000, None),
        ] {
            assert_eq!(file_mtime_stamp(secs, nanos), expected, "({secs}, {nanos})");
        }
    }
}
