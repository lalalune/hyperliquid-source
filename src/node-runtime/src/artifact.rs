//! Indexed node artifact loader and monotonic updater matching node #115
//! `node/src/artifact.rs` (`0x4ec71b0..0x4ec79f7`, `0x4e4cbb0..0x4e4d69b`).

mod metadata;
pub use metadata::{IndexedNodeMetadata, NodeMetadata};

use std::collections::BTreeMap;

use net_utils::rw_lock::{ProfiledRwLock, ReadSite};
use node115_base::lock_id::CodeLocation;

use crate::{Chain, error::NodeError};

mod cache;
mod signed;
mod update;
pub use cache::{NODE_ARTIFACT_CACHE, NODE_METADATA_CACHE, cache_path, write_cache};
pub use signed::SignedGossipArtifact;
pub(crate) use signed::Upload;
pub use update::{GossipArtifactIo, GossipArtifactRequest};

/// Observed artifact directory/name in `.rodata 0x9188e2`.
pub const NODE_ARTIFACT_DIR: &str = "node-artifact-2";
pub const NODE_METADATA_FILENAME: &str = "node_metadata.json";
pub const VISOR_METADATA_FILENAME: &str = "visor_metadata.json";

/// Observed updater poll interval at `.rodata 0x4593d0` (`f64 = 5.0` seconds).
pub const ARTIFACT_POLL_INTERVAL_SECS: f64 = 5.0;

/// Observed error message at `.rodata 0x434625` when remote artifact index fails to advance.
pub const INDEX_DID_NOT_INCREASE_MSG: &str = "download index did not increase";

/// Gossip's projection of a verified, indexed node artifact. The first
/// two words of the native payload do not participate in the map check.
#[derive(Clone, Debug, Default)]
pub struct GossipArtifact {
    pub index: u64,
    pub signers: BTreeMap<[u8; 20], [u8; 20]>,
    pub fraction: f64,
    /// Stored separately at +0x00..+0x10. Gossip uses only the hf fraction.
    pub oqf: Option<f64>,
}

/// The shared artifact used at node/src/gossip_config.rs line 387.
/// Changes to peer addresses have a separate source and lifetime.
#[derive(Debug)]
pub struct GossipArtifacts {
    chain: Chain,
    current: ProfiledRwLock<GossipArtifact>,
}

impl GossipArtifacts {
    /// 0x4ec71cd skips the cache and updater on chains 0 and 1.
    /// The loader supplies an already verified cache or fallback result.
    pub fn load(
        chain: Chain,
        verified: impl FnOnce(Chain) -> Result<GossipArtifact, NodeError>,
    ) -> Result<Self, NodeError> {
        let initial = match chain {
            Chain::Local | Chain::Sandbox => GossipArtifact::default(),
            Chain::Testnet | Chain::Mainnet => verified(chain)?,
        };
        Ok(Self::new(chain, initial))
    }

    fn new(chain: Chain, initial: GossipArtifact) -> Self {
        Self {
            chain,
            current: ProfiledRwLock::new("node_artifact", initial),
        }
    }

    /// 0x4e4cccd skips stale announcements before fetching. The verification
    /// boundary supplies the decoded artifact with its own index.
    pub fn refresh(
        &self,
        announced: u64,
        verified: impl FnOnce(Chain, u64) -> Result<GossipArtifact, NodeError>,
    ) -> Result<bool, NodeError> {
        if matches!(self.chain, Chain::Local | Chain::Sandbox)
            || announced <= self.current.read().index
        {
            return Ok(false);
        }
        let next = verified(self.chain, announced)?;
        if next.index != announced {
            return Err(NodeError::Config(format!(
                "invalid index: {} != {announced}",
                next.index
            )));
        }
        // The native updater has one writer. Keep publication monotonic
        // if callers overlap two loads while the lock is released.
        let (published, _) = self.current.compute_write(|current| {
            if current.index >= announced {
                return false;
            }
            *current = next;
            true
        });
        Ok(published)
    }

    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// 0x2a51460 / 0x4fc08b0 copy the policy under a read guard. Release
    /// the guard before hashing or recovering any signatures.
    pub fn snapshot(&self) -> GossipArtifact {
        self.current.compute_read(
            ReadSite::Caller(CodeLocation {
                fln: "node/src/gossip_config.rs",
                line: 387,
            }),
            GossipArtifact::clone,
        )
    }
}

/// Content variants observed in `.rodata 0x46593e..0x465988` (`IndexedArtifactContentSerde` at `0x465a39`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexedArtifactContent {
    NodeMetadata(String),
    VisorMetadata(String),
    HotfixMetadata(String),
    NodeArtifact(Vec<u8>),
    PublisherBinaryMetadata(String),
}

/// 2-element indexed artifact wrapper (`struct IndexedArtifactSerde with 2 elements`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedArtifact {
    pub index: u64,
    pub content: IndexedArtifactContent,
}

impl IndexedArtifact {
    /// Canonical JSON path format `<dir>/<index>.json` observed at `.rodata 0x439f04`.
    pub fn json_path(&self, dir: &str) -> String {
        format!("{dir}/{}.json", self.index)
    }
}

/// Monotonic artifact update tracker enforcing `node/src/artifact.rs` index progression.
#[derive(Clone, Debug)]
pub struct ArtifactUpdater {
    current: IndexedArtifact,
}

impl ArtifactUpdater {
    pub fn new(initial: IndexedArtifact) -> Self {
        Self { current: initial }
    }

    pub fn current(&self) -> &IndexedArtifact {
        &self.current
    }

    pub fn current_index(&self) -> u64 {
        self.current.index
    }

    /// Apply a newly downloaded artifact only if its index strictly increases.
    pub fn apply_update(&mut self, next: IndexedArtifact) -> Result<(), NodeError> {
        if next.index <= self.current.index {
            return Err(NodeError::Config(format!(
                "{INDEX_DID_NOT_INCREASE_MSG}: current={} next={}",
                self.current.index, next.index
            )));
        }
        self.current = next;
        Ok(())
    }
}
