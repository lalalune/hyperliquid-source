//! Typed reader of an indexed artifact.
pub use node_artifacts::NodeArtifact;
use node_artifacts::{IndexedArtifactContentSerde, IndexedArtifactSerde};
use serde::{de::Error, Deserialize, Deserializer};

/// An artifact whose content has the expected type.
pub struct Indexed<T> { pub content: T, pub index: u64 }

impl<'de> Deserialize<'de> for Indexed<NodeArtifact> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let IndexedArtifactSerde { hyperliquid_index, c } = IndexedArtifactSerde::deserialize(d)?;
        match c {
            IndexedArtifactContentSerde::NodeArtifact(content) => Ok(Indexed { content, index: hyperliquid_index }),
            _ => Err(D::Error::custom("invalid content")),
        }
    }
}

/// Uses the reader in its own crate.
pub fn read(v: serde_json::Value) -> serde_json::Result<Indexed<NodeArtifact>> { serde_json::from_value(v) }
