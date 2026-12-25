//! Offline continuation for the local arm of #115 mode 2. MIT.
use crate::cli::{CheckpointHandoff, NonValidatorGossip};
use net_utils::GossipStatus;
use node_runtime::{Chain, LocalAbciCheckpoint, NodeError, artifact::IndexedNodeMetadata};
use node115_abci::state::{StartupVersionError, validate_startup_hardfork};
use std::{net::Ipv4Addr, time::Duration};

#[derive(Debug, PartialEq, Eq)]
pub enum Startup {
    Local {
        checkpoint: LocalAbciCheckpoint,
        status: GossipStatus,
    },
    CatchUp(CheckpointHandoff),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Selection(NodeError),
    Version(StartupVersionError<String>),
}

/// The reader owns cache access. The caller must supply the trust decision
/// for the envelope. IndexedNodeMetadata only projects the typed fields.
pub fn select_local<L>(
    node: &NonValidatorGossip<L>,
    restored: Option<(Chain, LocalAbciCheckpoint)>,
    age: Duration,
    query: impl FnMut(Ipv4Addr, Duration) -> Result<Option<GossipStatus>, NodeError>,
    wait: impl FnMut(Duration) -> Result<(), NodeError>,
    read: impl FnOnce() -> Result<Vec<u8>, String>,
    trust: impl FnOnce(&[u8], u8, u64) -> Result<(), String>,
) -> Result<Startup, Failure> {
    let selected = node
        .select_checkpoint(restored, age, query, wait)
        .map_err(Failure::Selection)?;
    let CheckpointHandoff::Fresh(checkpoint) = selected else {
        return Ok(Startup::CatchUp(selected));
    };
    // The state word is read *after* local preparation, including any
    // scheduled freeze. The selector stays with the original startup input.
    validate_startup_hardfork(
        checkpoint.hardfork.version,
        node.artifacts.chain() as u8,
        read,
        |doc, selector, flag| {
            trust(doc, selector, flag)?;
            IndexedNodeMetadata::from_reader(doc.as_slice())
                .map(|indexed| indexed.metadata.hv)
                .map_err(|error| error.to_string())
        },
    )
    .map_err(Failure::Version)?;

    // 0x2aec373..0x2aec3b9. The current round travels separately.
    let status = GossipStatus {
        hardfork_height: checkpoint.hardfork_height,
        latest_height: checkpoint.height,
        hardfork: checkpoint.hardfork,
        latest_consensus_round: None,
    };
    Ok(Startup::Local { checkpoint, status })
}
