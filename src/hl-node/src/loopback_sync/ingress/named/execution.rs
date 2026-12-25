//! INFERRED #115 RE-012-peer-ingress. Execute only what state_start can
//! project back into the named state. Never substitute the engine's
//! private ledger digest for the native 59-slot state root.

use super::Verified;
use crate::{
    checkpoint_root::Node115RootReport, engine::NodeEngine, ledgers::Ledgers, state_start,
};
use global_constants::ChainName;
use node_runtime::peer_sync::{NvExecution, NvProposers};
use node115_abci::{
    abci_hash::blake3_hash,
    lt_hash::LtHashes,
    state::{named_checkpoint_typed::NamedCheckpoint, state_file::read_state_file},
};
use node115_client_block_success::Client;
use std::{io, path::Path};

pub(super) struct Replay {
    pub(super) expected: [u8; 32],
    state: NamedCheckpoint,
    engine: Option<Box<NodeEngine>>,
}

impl Replay {
    pub(super) fn start(
        chain: ChainName,
        dir: &Path,
        mut state: NamedCheckpoint,
        bytes: &[u8],
        expected: [u8; 32],
    ) -> io::Result<Box<Self>> {
        // inspect never opens a writable shard. Do not combine a named
        // checkpoint with an unrelated local engine checkpoint.
        let mut engine = Box::new(NodeEngine::inspect(chain, dir).map_err(io::Error::other)?);
        if !engine.has_no_state() {
            return Err(io::Error::other(
                "replay directory already has an engine checkpoint",
            ));
        }
        let ledgers = state_start::ledgers(&state, blake3_hash(bytes)).map_err(io::Error::other)?;
        let ledgers = Ledgers::decode(chain, &ledgers.encode()).map_err(io::Error::other)?;
        let ctx = &state.locus.ctx;
        let (height, round) = (ctx.height, ctx.round);
        let pair = [ctx.hardfork.version, ctx.hardfork.round];
        // Same lossless round trip required by open_from_state_file, over
        // the actual authenticated bytes, without reopening the input.
        state_start::update(&mut state, &ledgers, height, round).map_err(io::Error::other)?;
        if state.encode().map_err(io::Error::other)? != bytes {
            return Err(io::Error::other(
                "engine cannot preserve the named checkpoint",
            ));
        }
        engine
            .begin_from_state(ledgers, height, round)
            .map_err(io::Error::other)?;
        if engine.hardfork_pair() != pair {
            return Err(io::Error::other("replay hardfork mismatch"));
        }
        Ok(Box::new(Self {
            expected,
            state,
            engine: Some(engine),
        }))
    }

    pub(super) fn apply(
        &mut self,
        clients: Vec<Client>,
        consensus: &NvExecution<NvProposers>,
        batch: &Verified,
        hashes: &LtHashes,
    ) -> io::Result<[u8; 32]> {
        // A late action failure may follow earlier successful rows. Drop
        // the whole private engine on failure, never reuse a partial batch.
        let mut engine = self
            .engine
            .take()
            .ok_or_else(|| io::Error::other("replay already failed"))?;
        // client_to_node_block also accepts this offline-only envelope.
        // Public replay must derive its time from the signed block header.
        if clients
            .iter()
            .flat_map(|client| &client.attachments)
            .any(|a| a.bytes.starts_with(b"HLNACT01"))
        {
            return Err(io::Error::other("local action envelope in gossip replay"));
        }
        if engine.last_verified_block_digest().is_none() && batch.first_parent_digest != [0; 32] {
            engine
                .seed_verified_tip(batch.checkpoint_round, batch.first_parent_digest)
                .map_err(io::Error::other)?;
        }
        let applied = engine
            .apply_verified_clients(clients, consensus)
            .map_err(|e| io::Error::other(e.to_string()))?;
        if applied.blocks_applied != batch.count
            || engine.latest_height() != batch.verified_height
            || engine.latest_round() != batch.last_round
            || applied.last_block_digest != batch.last_digest
            || engine.is_frozen() != batch.frozen
        {
            return Err(io::Error::other(
                "executed position differs from verified batch",
            ));
        }
        // 0x5483850. Keep the initial state as the projection base for
        // every batch so previous time and map order also span boundaries.
        let mut projected = self.state.clone();
        state_start::update(
            &mut projected,
            engine.ledgers(),
            batch.verified_height,
            batch.last_round,
        )
        .map_err(io::Error::other)?;
        let bytes = projected.encode().map_err(io::Error::other)?;
        drop(projected);
        let frame = read_state_file(&bytes).map_err(io::Error::other)?;
        // None of the supported actions writes the native EVM shard.
        let report =
            Node115RootReport::from_state_file_extended_with_evm_lt_hashes(&frame, Some(hashes))
                .map_err(|e| io::Error::other(format!("replay root projection: {e:?}")))?;
        let root = report.compute_state_root().map_err(io::Error::other)?;
        self.engine = Some(engine);
        Ok(root)
    }
}
