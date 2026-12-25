//! Signature and index check of an uploaded node artifact. MIT.
use anyhow::{anyhow, bail, Result};
use base::{Chain, Signature};
pub use kinds::{Indexed, NodeArtifact};

pub struct SignedIndexedUpload { pub a: Vec<Signature>, pub b: Vec<Signature>, pub hvs: serde_json::Value }

#[inline(never)]
pub fn check(upload: &SignedIndexedUpload, chain: Chain, index: Option<u64>) -> Result<Indexed<NodeArtifact>> {
    let hash = base::blake3_hash(&serde_json::to_vec(&upload.hvs)?);
    if !base::enough_a(chain, &upload.a, hash) { bail!("invalid signatures (a)") }
    if !base::enough_b(chain, &upload.b, hash) { bail!("invalid signatures (b)") }
    let artifact: Indexed<NodeArtifact> = kinds::read(upload.hvs.clone())?;
    if let Some(index) = index {
        if artifact.index != index { return Err(anyhow!("invalid index: {} != {}", artifact.index, index)); }
    }
    Ok(artifact)
}
