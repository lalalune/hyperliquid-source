//! Gossip configuration and hot-reload gating matching node #115
//! `node/src/gossip_config.rs` (`.rodata 0x92a77b..0x92a878`, `node115-gossip-reload`).

#[cfg(unix)]
use node115_base::time::NaiveDateTime;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use crate::cli::Chain;
use crate::error::NodeError;

mod file;
#[cfg(unix)]
mod startup;
pub use file::{GossipConfigFile, RootNodeIp};
#[cfg(unix)]
pub use startup::{GossipStartup, StartupReport, ValidatorGossip};

/// Override config filename observed at `.rodata 0x92a85b`.
pub const OVERRIDE_GOSSIP_CONFIG_FILENAME: &str = "override_gossip_config.json";

/// Resolved form of the six fields at 0x5656a20. The last name ends
/// at 0x92a7f5, where the slow ABCI read counter's timing label starts.
/// `reserved_peer_ips` (+0x28) is a set in #115: its Debug impl 0x5431a50
/// prints `{..}` over a B-tree and its drop 0x5249e80 frees 0x38/0x98-byte
/// nodes (RE-012-node115-gossip-config-field-types). `root_node_ips` (+0x10)
/// keeps the four-byte `Ip(..)` entries, and `n_gossip_peers` (+0x0) stays an
/// Option: startup stores tag 0 at 0x5645408/0x5645b75, and only admission
/// applies the 8 (RE-012-node115-gossip-peer-count-option).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GossipConfigInner {
    pub root_node_ips: Vec<RootNodeIp>,
    pub try_new_peers: bool,
    pub chain: Chain,
    pub reserved_peer_ips: BTreeSet<Ipv4Addr>,
    pub n_gossip_peers: Option<usize>,
    pub split_client_blocks: bool,
}

impl GossipConfigInner {
    pub const DEFAULT_GOSSIP_PEERS: usize = 8;

    /// Connection admission reads the Option at 0x5a62b6f: tag 0 stores 8
    /// (0x5a62c23), otherwise the payload is clipped to 8..=100. The config
    /// keeps the original value for file reloads and diagnostics.
    pub fn effective_peer_limit(&self) -> usize {
        self.n_gossip_peers
            .map_or(Self::DEFAULT_GOSSIP_PEERS, |count| {
                count.clamp(Self::DEFAULT_GOSSIP_PEERS, 100)
            })
    }

    /// The root addresses in configuration order, duplicates included.
    pub fn root_ips(&self) -> impl ExactSizeIterator<Item = Ipv4Addr> + Clone + '_ {
        self.root_node_ips.iter().map(|&RootNodeIp::Ip(ip)| ip)
    }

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
        let cfg = Self::for_roots(chain, root_node_ips);
        cfg.validate()?;
        Ok(cfg)
    }

    /// The fixed startup value built at 0x5645408..0x5645435: no count,
    /// discovery on, no split, no reserved peers.
    fn for_roots(chain: Chain, root_node_ips: Vec<Ipv4Addr>) -> Self {
        Self {
            root_node_ips: root_node_ips.into_iter().map(RootNodeIp::Ip).collect(),
            try_new_peers: true,
            chain,
            reserved_peer_ips: BTreeSet::new(),
            n_gossip_peers: None,
            split_client_blocks: false,
        }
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

#[cfg(unix)]
#[derive(Clone, Debug)]
struct OverrideFile {
    path: PathBuf,
    last_check: Option<NaiveDateTime>,
    last_error: Option<NodeError>,
}

/// Hot-reloadable gossip config holder gated by node #115's metadata stamp check.
#[derive(Clone, Debug)]
pub struct GossipConfigReloader {
    current: GossipConfigInner,
    cached_stamp: [u32; 3],
    #[cfg(unix)]
    file: Option<OverrideFile>,
}

impl GossipConfigReloader {
    pub fn new(initial: GossipConfigInner, initial_stamp: [u32; 3]) -> Result<Self, NodeError> {
        initial.validate()?;
        Ok(Self {
            current: initial,
            cached_stamp: initial_stamp,
            #[cfg(unix)]
            file: None,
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
        let path = if directory == Path::new(".") {
            OVERRIDE_GOSSIP_CONFIG_FILENAME.into()
        } else {
            directory.join(OVERRIDE_GOSSIP_CONFIG_FILENAME)
        };
        if !path.is_file() {
            return Ok(None);
        }
        // After the regular-file probe (0x5645036), 0x57d260d reads fresh
        // metadata. Its failures join decoder errors at 0x57d2652 (tag 0x41
        // at 0x56453db), so they cannot select a chain default.
        let invalid = |err: &dyn std::fmt::Display| NodeError::InvalidConfigFln {
            fln: path.display().to_string(),
            err: err.to_string(),
        };
        let modified = fs::metadata(&path)
            .and_then(|metadata| metadata.modified())
            .map_err(|err| invalid(&err))?;
        let elapsed = modified
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|err| invalid(&err))?;
        let seconds = u32::try_from(elapsed.as_secs()).map_err(|err| invalid(&err))?;
        let stamp = file_mtime_stamp(i64::from(seconds), 0)
            .expect("all u32 Unix seconds have a representable date");
        Self::from_stamped_override(path, chain, stamp).map(Some)
    }

    #[cfg(unix)]
    fn from_stamped_override(
        path: PathBuf,
        chain: Chain,
        stamp: [u32; 3],
    ) -> Result<Self, NodeError> {
        // The decoder's failed probe (0x50dbce5) formats 0x446b15
        // and returns tag 2. Startup wraps it like other decode failures.
        let file = GossipConfigFile::read_resolved(&path).map_err(|error| match error {
            NodeError::MissingConfigFln(fln) => NodeError::InvalidConfigFln {
                err: format!("missing file: {fln}"),
                fln,
            },
            other => other,
        })?;
        if file.chain != chain {
            return Err(NodeError::Config(format!(
                "{} specifies chain {}, expected {}",
                path.display(),
                file.chain.as_str(),
                chain.as_str()
            )));
        }
        let mut tracker = Self::new(file.into_runtime()?, stamp)?;
        tracker.file = Some(OverrideFile {
            path,
            last_check: None,
            last_error: None,
        });
        Ok(tracker)
    }

    /// The watcher 0x57d2200 builds for run-validator's fallback (called from
    /// 0x5644e73 with create = false). Without a regular file it keeps the
    /// default value of 0x57d2274..0x57d22a9: no roots, discovery on, no
    /// split, no reserved peers, no count. Neither branch applies the root
    /// assertion. Both start at the epoch stamp 0xf6401a (0x57d2347,
    /// 0x57d245e), so the first poll rereads a newer file.
    ///
    /// A regular file is loaded again (0x57d2392). The modification time is
    /// read first. A failure is reported once and kept at +0x78 (0x57d2498).
    #[cfg(unix)]
    pub(crate) fn validator_fallback(
        chain: Chain,
        path: PathBuf,
        report: impl FnOnce(&NodeError),
    ) -> Self {
        let mut tracker = Self {
            current: GossipConfigInner::for_roots(chain, Vec::new()),
            cached_stamp: file_mtime_stamp(0, 0).expect("the epoch is representable"),
            file: None,
        };
        let mut last_error = None;
        if path.is_file() {
            let loaded = fs::metadata(&path)
                .map_err(|err| NodeError::Config(format!("metadata for {}: {err}", path.display())))
                .and_then(|metadata| metadata_stamp(&path, &metadata))
                .and_then(|stamp| Ok((stamp, GossipConfigFile::read_resolved(&path)?)));
            match loaded {
                // 0x57d249e copies the loaded watcher without startup's checks.
                Ok((stamp, file)) => {
                    tracker.current = file.into_snapshot();
                    tracker.cached_stamp = stamp;
                }
                Err(error) => {
                    report(&error);
                    last_error = Some(error);
                }
            }
        }
        tracker.file = Some(OverrideFile {
            path,
            last_check: None,
            last_error,
        });
        tracker
    }

    /// The error at +0x78 is replaced on a failed parse and cleared on
    /// success. A metadata error or unchanged stamp leaves it alone.
    #[cfg(unix)]
    pub fn last_load_error(&self) -> Option<&NodeError> {
        self.file.as_ref()?.last_error.as_ref()
    }

    /// Poll the startup override before reading admission limits. The UTC
    /// gate (0x154ce40) advances before stat, even when stat or parsing fails.
    /// The file stamp advances only on a successful replacement (0x57d317f).
    #[cfg(unix)]
    pub fn poll_override_at(&mut self, now: NaiveDateTime) -> bool {
        let Some(file) = &mut self.file else {
            return false;
        };
        if let Some(previous) = file.last_check {
            // 0x57d270f installs exactly five seconds. An overflowing
            // deadline falls back to the maximum representable date.
            let delay = Duration::from_secs(5);
            if previous >= NaiveDateTime::MAX - delay || now <= previous + delay {
                return false;
            }
        }
        file.last_check = Some(now);
        let Ok(metadata) = fs::metadata(&file.path) else {
            return false;
        };
        let Ok(stamp) = metadata_stamp(&file.path, &metadata) else {
            return false;
        };
        if !metadata_gate_opens(stamp, self.cached_stamp) {
            return false;
        }
        match GossipConfigFile::read_resolved(&file.path) {
            Ok(config) => {
                self.current = config.into_snapshot();
                self.cached_stamp = stamp;
                file.last_error = None;
                true
            }
            Err(error) => {
                file.last_error = Some(error);
                false
            }
        }
    }

    /// Apply a decoded snapshot only for a strictly newer stamp. The root
    /// assertion belongs to initial construction, not replacement (0x57d311e).
    pub fn try_reload(
        &mut self,
        stamp: [u32; 3],
        candidate: GossipConfigInner,
    ) -> Result<bool, NodeError> {
        self.try_reload_with(stamp, true, || Ok(candidate))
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
        // Mirror the error store below: only the watched file's own
        // successful parse clears its recorded load error.
        let watched = self.file.as_ref().is_some_and(|file| file.path == path);
        self.try_reload_with(stamp, watched, || load(path))
            .inspect_err(|error| {
                // Only a failed decode of the watched file writes +0x78
                // (0x57d3104). Stat errors and stale stamps bypass that store.
                if let Some(file) = &mut self.file
                    && file.path == path
                {
                    file.last_error = Some(error.clone());
                }
            })
    }

    /// Reload the native gossip configuration file, including its extension-selected decoder.
    #[cfg(unix)]
    pub fn try_reload_file(&mut self, path: &Path) -> Result<bool, NodeError> {
        let path = file::resolve_path(path);
        self.try_reload_from_path(&path, |resolved| {
            GossipConfigFile::read_resolved(resolved).map(GossipConfigFile::into_snapshot)
        })
    }

    fn try_reload_with(
        &mut self,
        stamp: [u32; 3],
        clear_last_error: bool,
        load: impl FnOnce() -> Result<GossipConfigInner, NodeError>,
    ) -> Result<bool, NodeError> {
        if !metadata_gate_opens(stamp, self.cached_stamp) {
            return Ok(false);
        }
        self.current = load()?;
        self.cached_stamp = stamp;
        #[cfg(unix)]
        if clear_last_error && let Some(file) = &mut self.file {
            file.last_error = None;
        }
        #[cfg(not(unix))]
        let _ = clear_last_error;
        Ok(true)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn missing_after_stamp_is_an_invalid_selected_override() {
        let dir = std::env::temp_dir().join(format!("gossip-stamped-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
        fs::write(&path, b"{").unwrap();
        let stamp = metadata_stamp(&path, &fs::metadata(&path).unwrap()).unwrap();
        fs::remove_file(&path).unwrap();

        // Stop between timestamp and decode without racing another thread.
        let decode = || {
            GossipConfigReloader::from_stamped_override(path.clone(), Chain::Testnet, stamp)
                .unwrap_err()
        };
        let removed = decode();
        fs::create_dir(&path).unwrap();
        let replaced = decode();
        let initial = GossipConfigReloader::from_startup_override(&dir, Chain::Testnet).unwrap();
        fs::remove_dir_all(dir).unwrap();

        assert!(initial.is_none());
        for error in [removed, replaced] {
            assert_eq!(
                error,
                NodeError::InvalidConfigFln {
                    fln: path.display().to_string(),
                    err: format!("missing file: {}", path.display()),
                }
            );
        }
    }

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
