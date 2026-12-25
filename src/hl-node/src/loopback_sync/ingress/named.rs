//! INFERRED #115 RE-012-peer-ingress. Initialize the NV verifier directly
//! from the canonical named checkpoint, before any engine translation.
//! A local pin or reauthenticated startup proof can anchor a named root.
//! No state is written.

use super::{
    AdmittedTimestamp, GossipConfigInner, LocalAbciCheckpoint, LocalStatusPlan, ParentAnchor,
    admit, signed_version_at,
};
use crate::client_block_sync::{
    client_block_digest, client_block_round, client_parent_hash, client_parent_round,
};
use crate::gossip::ExecutionProposers;
use global_constants::ChainName;
use node_runtime::{
    NodeError,
    connections::ReplaySchedule,
    home_node::HomeNodeState,
    peer_sync::{
        BootstrapReply, NvExecution, NvExecutionSnapshot, NvProposers, NvReplay, NvStakeSnapshot,
        ReplayOutcome,
    },
};
use node115_abci::state::{
    named_checkpoint_typed::{NamedCheckpoint, decode_named_checkpoint},
    restore::CheckpointFormat,
    state_scalars::Scalar,
    validate_startup_hardfork,
};
use node115_consensus::BlockProposerProvider;
use std::{collections::BTreeMap, io, ops::ControlFlow, path::Path, sync::Mutex, time::Duration};

mod execution;

/// INFERRED #115. Keep the last proof separate from the immutable
/// checkpoint. Delivery at 0x5a82670 does not advance execution history.
pub struct NamedVerifier {
    position: LocalAbciCheckpoint,
    time: AdmittedTimestamp,
    parent: ParentAnchor,
    verified: Option<Verified>,
    signed_snapshot: bool,
    matched: Option<([u8; 32], Box<node115_abci::lt_hash::LtHashes>)>,
    consensus: Mutex<NvExecution<NvProposers>>,
    replay: Option<Box<execution::Replay>>,
}

#[derive(Clone, Copy)]
pub struct Verified {
    pub checkpoint_height: u64,
    pub checkpoint_round: u64,
    pub verified_height: u64,
    pub frozen: bool,
    pub local_root: Option<[u8; 32]>,
    pub parent_from_qc: bool,
    pub count: usize,
    pub first_round: u64,
    pub first_parent_digest: [u8; 32],
    pub last_round: u64,
    pub last_digest: [u8; 32],
}

impl NamedVerifier {
    pub fn open(
        chain: ChainName,
        path: &Path,
        parent: Option<[u8; 32]>,
        expected_root: Option<[u8; 32]>,
    ) -> io::Result<Self> {
        Self::open_at_release(chain, path, parent, expected_root, 115)
    }

    /// A different signed chain release is a read-only input. In that
    /// mode the operator must also supply the independent state root.
    pub fn open_at_release(
        chain: ChainName,
        path: &Path,
        parent: Option<[u8; 32]>,
        expected_root: Option<[u8; 32]>,
        release: u64,
    ) -> io::Result<Self> {
        Self::open_with_replay(chain, path, parent, expected_root, release, None)
    }

    /// INFERRED #115. Optional comparison with an independently supplied
    /// final state root. This never writes to the source checkpoint.
    pub fn open_with_replay(
        chain: ChainName,
        path: &Path,
        parent: Option<[u8; 32]>,
        expected_root: Option<[u8; 32]>,
        release: u64,
        replay_root: Option<[u8; 32]>,
    ) -> io::Result<Self> {
        if replay_root.is_some() && expected_root.is_none() {
            return Err(io::Error::other(
                "--replay-root requires --checkpoint-root or an admitted startup directory",
            ));
        }
        if release != 115 && expected_root.is_none() {
            return Err(io::Error::other(
                "explicit release requires --checkpoint-root or an admitted startup directory",
            ));
        }
        if !matches!(chain, ChainName::Testnet | ChainName::Mainnet) {
            return Err(io::Error::other(
                "native verification requires Testnet or Mainnet",
            ));
        }
        // Match check-reachability's decoder selection (0x422e4f7).
        let name = path.file_name().unwrap_or_default().as_encoded_bytes();
        if CheckpointFormat::from_resolution(9, name) != CheckpointFormat::Rmp {
            return Err(io::Error::other("native verification requires a .rmp file"));
        }
        Self::from_bytes(
            chain,
            path.parent().unwrap_or(Path::new(".")),
            std::fs::read(path)?,
            parent,
            expected_root,
            None,
            release,
            replay_root,
        )
    }

    /// The caller must have authenticated both signer gates and the linked
    /// hash with EvmCheckpointHome::admit_state_reply. Use the very bytes
    /// that were authenticated, even if the file changes during admission.
    pub fn from_admitted(
        chain: ChainName,
        dir: &Path,
        state: node_runtime::connections::AdmittedState,
        parent: Option<[u8; 32]>,
        pin: Option<[u8; 32]>,
    ) -> io::Result<Self> {
        Self::from_admitted_at_release(chain, dir, state, parent, pin, 115)
    }

    /// Same authenticated input requirement as `from_admitted`. The
    /// release index must come from outside the peer and the receipt.
    pub fn from_admitted_at_release(
        chain: ChainName,
        dir: &Path,
        state: node_runtime::connections::AdmittedState,
        parent: Option<[u8; 32]>,
        pin: Option<[u8; 32]>,
        release: u64,
    ) -> io::Result<Self> {
        Self::from_admitted_with_replay(chain, dir, state, parent, pin, release, None)
    }

    /// Same admission requirements as from_admitted_at_release. The
    /// optional post-state pin is supplied separately by the operator.
    pub fn from_admitted_with_replay(
        chain: ChainName,
        dir: &Path,
        state: node_runtime::connections::AdmittedState,
        parent: Option<[u8; 32]>,
        pin: Option<[u8; 32]>,
        release: u64,
        replay_root: Option<[u8; 32]>,
    ) -> io::Result<Self> {
        if !matches!(chain, ChainName::Testnet | ChainName::Mainnet) {
            return Err(io::Error::other(
                "signed startup requires Testnet or Mainnet",
            ));
        }
        if pin.is_some_and(|value| value != state.abci_digest) {
            return Err(io::Error::other(
                "signed checkpoint disagrees with --checkpoint-root",
            ));
        }
        Self::from_bytes(
            chain,
            dir,
            state.serialized_state.0,
            parent,
            Some(state.abci_digest),
            Some(state.height),
            release,
            replay_root,
        )
    }

    fn from_bytes(
        chain: ChainName,
        dir: &Path,
        bytes: Vec<u8>,
        parent: Option<[u8; 32]>,
        expected_root: Option<[u8; 32]>,
        signed_height: Option<u64>,
        release: u64,
        replay_root: Option<[u8; 32]>,
    ) -> io::Result<Self> {
        // The #115 named writer includes every child and its canonical map
        // keys. The existing strict decoder also checks full consumption.
        let state = decode_named_checkpoint(&bytes).map_err(io::Error::other)?;
        if state.locus.chn != chain {
            return Err(io::Error::other("native checkpoint chain mismatch"));
        }
        let ctx = &state.locus.ctx;
        if signed_height.is_some_and(|height| height != ctx.height) {
            return Err(io::Error::other("signed checkpoint height mismatch"));
        }
        let selector = node_runtime::Chain::from(chain);
        validate_startup_hardfork(
            ctx.hardfork.version,
            selector as u8,
            || signed_version_at(selector, dir, release),
            |version, _, _| {
                version.ok_or_else(|| {
                    io::Error::other("native verification requires node_metadata.json")
                })
            },
        )
        .map_err(|err| io::Error::other(err.to_string()))?;
        if ctx.round < ctx.hardfork.round
            || ctx.round == u64::MAX
            || ctx.height < ctx.hardfork_height
        {
            return Err(io::Error::other(
                "native checkpoint position is outside the fork",
            ));
        }
        // A named Exchange file carries no verified predecessor digest.
        // Only the initial fork boundary has a known zero predecessor.
        let parent = match parent {
            Some(digest) if digest != [0; 32] && ctx.round > ctx.hardfork.round => {
                ParentAnchor::Digest(digest)
            }
            None if expected_root.is_some()
                && ctx.round > ctx.hardfork.round
                && ctx.height > ctx.hardfork_height =>
            {
                ParentAnchor::Certified
            }
            zero if zero.unwrap_or_default() == [0; 32]
                && ctx.round == ctx.hardfork.round
                && ctx.height == ctx.hardfork_height =>
            {
                ParentAnchor::Digest([0; 32])
            }
            _ => {
                return Err(io::Error::other(
                    "expected a trusted --tip-digest or authenticated checkpoint root after the fork boundary",
                ));
            }
        };
        // This pin is either supplied independently or covered by the
        // verified linked state hash. The adjacent EVM data is only input
        // to the calculation, never the authority for its result.
        let matched = if let Some(expected) = expected_root {
            let frame = node115_abci::state::state_file::read_state_file(&bytes)
                .map_err(|e| io::Error::other(e.to_string()))?;
            let (report, hashes) = crate::abci_state_file::paired_report(
                dir,
                &frame,
                ctx.height,
                signed_height.is_some(),
            )
            .map_err(io::Error::other)?;
            let computed = report.compute_state_root().map_err(io::Error::other)?;
            if computed != expected {
                return Err(io::Error::other("checkpoint root mismatch"));
            }
            Some((computed, Box::new(hashes)))
        } else {
            None
        };
        let replay_input = replay_root.map(|root| (root, bytes));
        // Local admission policy. Do not start with a future history or
        // rely solely on the home-key bonus for a missing profile table.
        let staking = &state.c_staking;
        let stakes = &staking.stakes.epoch_values.round_to_val;
        let jailed = &staking.jailed_signers.epoch_values.round_to_val;
        if stakes.keys().chain(jailed.keys()).any(|&r| r > ctx.round) {
            return Err(io::Error::other("checkpoint history exceeds the tip"));
        }
        let execution = execution_snapshot(&state);
        let Some(set) = execution.history.lookup(ctx.round) else {
            return Err(io::Error::other("missing checkpoint stake history"));
        };
        if !staking
            .validator_to_profile
            .values()
            .any(|p| set.stakes.contains(&p.signer.0))
        {
            return Err(io::Error::other("missing checkpoint signer profiles"));
        }
        // Exercise both historical lookups and the actual schedule before
        // dialing, including the distinction between an empty and absent set.
        ExecutionProposers(&execution)
            .proposer_for_block(ctx.round + 1, ctx.round)
            .map_err(|e| {
                io::Error::other(format!("missing checkpoint proposer schedule: {e:?}"))
            })?;
        let position = LocalAbciCheckpoint {
            height: ctx.height,
            round: ctx.round,
            hardfork_height: ctx.hardfork_height,
            hardfork: net_utils::Hardfork {
                version: ctx.hardfork.version,
                round: ctx.hardfork.round,
            },
            // EXCHANGE_SCALARS[1] is slot 13, scheduled_freeze_height.
            scheduled_freeze_height: match state.scalars[1] {
                Some(Scalar::None) => None,
                Some(Scalar::U64(height)) => Some(height),
                _ => return Err(io::Error::other("missing scheduled freeze field")),
            },
        };
        let time = AdmittedTimestamp {
            packed_date: ctx.time.packed_date as u32,
            second_of_day: ctx.time.seconds,
            nanoseconds: ctx.time.nanos,
        };
        let replay = match replay_input {
            Some((root, bytes)) => Some(execution::Replay::start(chain, dir, state, &bytes, root)?),
            None => None,
        };
        Ok(Self {
            position,
            time,
            replay,
            parent,
            verified: None,
            signed_snapshot: signed_height.is_some(),
            matched,
            consensus: Mutex::new(execution),
        })
    }

    pub fn status_plan(&self, config: &GossipConfigInner) -> io::Result<LocalStatusPlan> {
        super::status_plan(self.position, Some(self.time), config)
    }

    pub fn tip(&self) -> (u64, [u64; 2]) {
        (
            self.verified.map_or(self.position.round, |v| v.last_round),
            self.consensus.lock().unwrap().context.pair,
        )
    }

    pub fn signed_snapshot(&self) -> bool {
        self.signed_snapshot
    }

    pub fn uses_parent_certificate(&self) -> bool {
        self.verified.is_none() && matches!(self.parent, ParentAnchor::Certified)
    }

    pub fn matched_root(&self) -> Option<[u8; 32]> {
        self.matched.as_ref().map(|(root, _)| *root)
    }

    pub fn replay_root(&self) -> Option<[u8; 32]> {
        self.replay.as_ref().map(|replay| replay.expected)
    }

    /// EVM records used in the successful paired root comparison.
    pub fn matched_evm_hashes(&self) -> Option<&node115_abci::lt_hash::LtHashes> {
        self.matched.as_ref().map(|(_, hashes)| &**hashes)
    }

    pub fn step<'a>(
        &mut self,
        replay: NvReplay<'a>,
        query: impl FnOnce(u64, u64, Duration) -> Result<BootstrapReply, NodeError>,
    ) -> io::Result<(ControlFlow<ReplayOutcome, NvReplay<'a>>, Option<Verified>)> {
        // Only the first parent can be supplied by the checkpoint's QC.
        // Later batches must extend the actual verified block, including
        // when both proofs arrived in a single gap response.
        let (height, round, parent) = match self.verified {
            None => (self.position.height, self.position.round, self.parent),
            Some(prev) => (
                prev.verified_height,
                prev.last_round,
                ParentAnchor::Digest(prev.last_digest),
            ),
        };
        let warnings = self.consensus.get_mut().unwrap().history.warnings.get();
        let (flow, rows) = admit(replay, query, &self.consensus, parent)?;
        let Some(last) = rows.last() else {
            return Ok((flow, None));
        };
        if client_parent_round(&rows[0].block.header.parent) != round {
            return Err(io::Error::other(
                "batch does not extend the checkpoint round",
            ));
        }
        // INFERRED local policy. Unlike a running execution worker, a
        // fixed checkpoint cannot refresh a stale stake or jailed lookup.
        // The target counts these warnings. Do not publish a result on one.
        if self.consensus.get_mut().unwrap().history.warnings.get() != warnings {
            return Err(io::Error::other("batch needs newer checkpoint history"));
        }
        let verified_height = height
            .checked_add(rows.len() as u64)
            .ok_or_else(|| io::Error::other("verified height overflow"))?;
        if self
            .position
            .scheduled_freeze_height
            .is_some_and(|freeze| verified_height > freeze)
        {
            return Err(io::Error::other("batch exceeds scheduled freeze"));
        }
        let mut batch = Verified {
            checkpoint_height: self.position.height,
            checkpoint_round: self.position.round,
            verified_height,
            local_root: None,
            frozen: self.position.scheduled_freeze_height == Some(verified_height),
            parent_from_qc: self.uses_parent_certificate(),
            count: rows.len(),
            first_round: client_block_round(&rows[0].block.header.parent),
            first_parent_digest: client_parent_hash(&rows[0].block.header.parent),
            last_round: client_block_round(&last.block.header.parent),
            last_digest: client_block_digest(&last.block.header),
        };
        if let Some(replay) = self.replay.as_mut() {
            let (_, hashes) = self
                .matched
                .as_ref()
                .ok_or_else(|| io::Error::other("missing paired checkpoint root"))?;
            batch.local_root =
                Some(replay.apply(rows, self.consensus.get_mut().unwrap(), &batch, hashes)?);
        }
        self.verified = Some(batch);
        Ok((flow, self.verified))
    }
}

// At 0x2cbfd10 the checkpoint is still compact. The execution history
// producer walks each retained row. Its validator set belongs to that
// row and must not be replaced with the tracker's current set.
fn execution_snapshot(state: &NamedCheckpoint) -> NvExecution<NvProposers> {
    let ctx = &state.locus.ctx;
    let staking = &state.c_staking;
    let mut home = HomeNodeState::new(state.locus.chn.into());
    for (key, profile) in &staking.validator_to_profile {
        home.signers.insert(key.0, profile.signer.0);
    }
    // S+0xe78 and S+0x1090. Resolve the same raw key twice before
    // projecting signer addresses at 0x42254aa.
    let own: BTreeMap<_, _> = staking
        .delegations
        .validator_to_state
        .iter()
        .filter_map(|(key, delegation)| {
            Some((
                key.0,
                delegation.delegator_to_epoch_delegation.get(key)?.current.0,
            ))
        })
        .collect();
    let stakes: Vec<_> = staking
        .stakes
        .epoch_values
        .round_to_val
        .iter()
        .map(|(&round, row)| {
            let raw = NvStakeSnapshot {
                limit: row.max_n_validators,
                weights: row
                    .validator_to_stake
                    .iter()
                    .map(|(key, stake)| (key.0, stake.e.0))
                    .collect(),
                validators: row.hv.iter().map(|key| key.0).collect(),
            };
            (
                round,
                raw.history_value(&home, staking.self_delegation_requirement.0, &own),
            )
        })
        .collect();
    let jailed: Vec<_> = staking
        .jailed_signers
        .epoch_values
        .round_to_val
        .iter()
        .map(|(&round, row)| (round, row.iter().map(|key| key.0).collect()))
        .collect();
    let snapshot = NvExecutionSnapshot {
        jailed: &jailed,
        stakes: &stakes,
        execution: ctx.round,
        order: None,
        interval_ms: 0,
    };
    snapshot
        .initialize(
            [ctx.hardfork.version, ctx.hardfork.round],
            &home,
            &mut ReplaySchedule::default(),
        )
        .0
}
