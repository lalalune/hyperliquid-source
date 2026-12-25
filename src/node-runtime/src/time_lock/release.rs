//! The files of a visor release on the binaries server, and the signed
//! metadata that names the hash of the binary (#115 `0x15a20a0`, `0x1585990`,
//! `0x1586d10`). Evidence: research/work-items/RE-012-i3927-time-lock-release-io.
use net_utils::WireSignature;
use serde::{Deserialize, de::IgnoredAny};

use super::VisorKind;
use crate::artifact::{Upload, VISOR_METADATA_FILENAME};
use crate::{Chain, NodeError};

/// Paths below the server address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseFiles {
    pub metadata: String,
    pub binary: String,
    /// `+0x128`: `<binary>.asc` holds a signature that gpg must accept.
    pub signed: bool,
}

/// All five variants are known to the readers. One of them is wanted.
#[derive(Deserialize)]
enum Content {
    NodeMetadata(IgnoredAny),
    VisorMetadata(VisorMetadata),
    HotfixMetadata(IgnoredAny),
    NodeArtifact(IgnoredAny),
    PublisherBinaryMetadata(PublisherBinaryMetadata),
}

#[derive(Deserialize)]
struct VisorMetadata {
    #[serde(deserialize_with = "super::monitor::hash::deserialize")]
    bh: [u8; 32],
}

#[derive(Deserialize)]
struct PublisherBinaryMetadata {
    n: PublisherBinary,
    #[serde(deserialize_with = "super::monitor::hash::deserialize")]
    bh: [u8; 32],
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum PublisherBinary {
    BridgeVoter,
    ReferenceOraclePublisher,
    OutcomeVoter,
    Visor,
}

impl PublisherBinary {
    fn name(self) -> &'static str {
        match self {
            Self::BridgeVoter => "bridge-voter",
            Self::ReferenceOraclePublisher => "reference-oracle-publisher",
            Self::OutcomeVoter => "outcome-voter",
            Self::Visor => "visor",
        }
    }
}

impl VisorKind {
    /// The kind that polls this directory.
    pub fn of_staging(staging: &str) -> Option<Self> {
        [Self::HlVisor, Self::PublisherVisor]
            .into_iter()
            .find(|kind| kind.staging_name() == staging)
    }

    /// Release tags 2 and 3 of `0x15a20a0`.
    pub fn release_files(self, index: u64) -> ReleaseFiles {
        let release = format!("{}/{index}", self.staging_name());
        match self {
            Self::HlVisor => ReleaseFiles {
                metadata: format!("{release}/{VISOR_METADATA_FILENAME}"),
                binary: format!("{release}/hl-visor"),
                signed: true,
            },
            Self::PublisherVisor => ReleaseFiles {
                metadata: format!("{release}_metadata.json"),
                binary: release,
                signed: false,
            },
        }
    }

    /// The hash in a downloaded metadata file, once both signer lists of the
    /// chain accept it. `recover` must authenticate a row against the digest.
    ///
    /// # Panics
    /// The signer check has no list for the local chain (`0x14cdae1`).
    pub fn metadata_hash(
        self,
        text: &str,
        chain: Chain,
        index: u64,
        recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
    ) -> Result<[u8; 32], NodeError> {
        // Shell::output trims its text (0x150caf0) before the reader.
        let (found, content) = Upload::parse(text.trim())?.indexed(chain, recover)?;
        let (binary, hash) = match (self, content) {
            (Self::HlVisor, Content::VisorMetadata(VisorMetadata { bh })) => (None, bh),
            (
                Self::PublisherVisor,
                Content::PublisherBinaryMetadata(PublisherBinaryMetadata { n, bh }),
            ) => (Some(n), bh),
            _ => return Err(NodeError::Config("invalid content".into())),
        };
        if found != index {
            return Err(NodeError::Config(format!(
                "invalid index: {found} != {index}"
            )));
        }
        match binary {
            Some(name) if name != PublisherBinary::Visor => Err(NodeError::Config(format!(
                "unexpected publisher binary: {}",
                name.name()
            ))),
            _ => Ok(hash),
        }
    }
}
