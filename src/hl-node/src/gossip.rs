//! Connect the gossip Client decoder to the #115 signed-block and QC verifiers.
//! The context, historical stake sets and proposer schedule must belong to
//! the same execution snapshot.

mod checkpoint;
mod evm_state;
pub use checkpoint::NativeEvmCheckpointStore;
pub use evm_state::{NativeEvmSnapshot, NativeEvmState};

use node_runtime::{
    gossip_rpc::wire::Client,
    peer_sync::{self, ClientBatchError},
};
use node115_consensus::{
    Address, BlockAdmissionError, BlockProposerProvider, BlockRuleError, Context, ProposerError,
    StakeSetProvider, jailed_validators_query_round, nested_certificate::stake::StakeMap,
    select_proposer, verification_primitives, verify_signed_block,
};

pub type GossipBatchError<E> = ClientBatchError<BlockAdmissionError<BlockRuleError<E>>>;

/// Validate a retained batch before releasing any of its clients to execution.
/// The last round comes from the stream's successful publications.
pub fn verify_client_batch<L: BlockProposerProvider>(
    clients: &[Client],
    last_send_round: u64,
    context: &Context,
    stakes: &impl StakeSetProvider,
    proposers: &L,
) -> Result<(), GossipBatchError<L::Error>> {
    let primitives = verification_primitives();
    peer_sync::verify_client_batch(
        clients,
        last_send_round,
        context,
        stakes,
        &primitives,
        |block, signature, ctx| {
            verify_signed_block(block, signature, ctx, stakes, &primitives, proposers)
        },
    )
}

/// Use the same consensus admission for each proof reached by NvStream::forward_client_blocks.
pub fn verify_snapshot<L: BlockProposerProvider>(
    batch: &[Client],
    last: u64,
    state: &peer_sync::NvExecution<L>,
) -> Result<(), GossipBatchError<L::Error>> {
    verify_client_batch(
        batch,
        last,
        &state.context,
        &state.history,
        &state.proposers,
    )
}

/// Feed one decoded Client to the non-validator stream. Verification and
/// publication use the same historical stake and proposer snapshot.
pub fn receive_client<L: BlockProposerProvider>(
    stream: &mut peer_sync::NvStream,
    client: Client,
    execution: &std::sync::Mutex<peer_sync::NvExecution<L>>,
    io: &mut impl peer_sync::NvStreamIo,
) -> Result<usize, peer_sync::NvStreamError<BlockAdmissionError<BlockRuleError<L::Error>>>> {
    stream.receive(client, execution, io, verify_snapshot)
}

/// Resume one decoded Block using the peer's typed ClientBlocks RPC.
/// The caller can yield on Continue and keeps the same peer and execution
/// state across resumptions.
pub fn replay_step<'a, L: BlockProposerProvider>(
    replay: peer_sync::NvReplay<'a>,
    peer: std::net::SocketAddrV4,
    execution: &std::sync::Mutex<peer_sync::NvExecution<L>>,
    io: &mut impl peer_sync::NvStreamIo,
) -> Result<
    std::ops::ControlFlow<peer_sync::ReplayOutcome, peer_sync::NvReplay<'a>>,
    peer_sync::NvStreamError<BlockAdmissionError<BlockRuleError<L::Error>>>,
> {
    replay.step(
        |first, last, budget| {
            node_runtime::gossip_rpc::query_bootstrap_blocks(peer, first, last, budget)
        },
        execution,
        io,
        verify_snapshot,
    )
}

/// Proposer inputs kept alongside the execution stake history. A missing
/// snapshot differs from an empty set of jailed validators.
#[derive(Default)]
pub struct BatchProposers {
    pub jailed_base: u64,
    pub jailed: std::collections::BTreeMap<u64, Vec<Address>>,
    /// Strictly increasing, as are the addresses in each jailed snapshot.
    pub extra_members: Vec<Address>,
}

/// Borrow the verifier's stake sets and diagnostic counter for block rules.
pub struct BatchSchedule<'a>(pub &'a peer_sync::NvExecution<BatchProposers>);

impl BlockProposerProvider for BatchSchedule<'_> {
    type Error = ProposerError;

    fn proposer_for_block(&self, block_round: u64, query: u64) -> Result<Address, ProposerError> {
        let history = &self.0.history;
        let inputs = &self.0.proposers;
        // Both #115 lookups use the same query and counter. The branch at
        // 0x595cb74 skips the stake lookup (including its warning) on failure.
        let (cutoff, warn) = jailed_validators_query_round(
            history.base,
            history.execution,
            inputs.jailed_base,
            query,
        );
        if warn {
            history.warnings.set(history.warnings.get().wrapping_add(1));
        }
        let (_, blocked) = inputs
            .jailed
            .range(..=cutoff)
            .next_back()
            .ok_or(ProposerError::MissingHistory)?;
        let set = history.lookup(query).ok_or(ProposerError::MissingHistory)?;
        let weights: Vec<_> = match &set.stakes {
            StakeMap::Tree(tree) => tree.iter().map(|(&key, &weight)| (key, weight)).collect(),
            StakeMap::Ring { rows, head, len } => {
                if *len > rows.len() || (*head >= rows.len() && *head != 0) {
                    return Err(ProposerError::InvalidSnapshot);
                }
                let (front, tail) = rows.split_at(*head);
                tail.iter()
                    .chain(front)
                    .take(*len)
                    .map(|row| (row.key, row.weight))
                    .collect()
            }
        };
        select_proposer(blocked, &inputs.extra_members, &weights, block_round)
    }
}

/// Offline NvStream verification callback for a shared execution history.
pub fn verify_execution_batch(
    clients: &[Client],
    last_send_round: u64,
    state: &peer_sync::NvExecution<BatchProposers>,
) -> Result<(), GossipBatchError<ProposerError>> {
    verify_client_batch(
        clients,
        last_send_round,
        &state.context,
        &state.history,
        &BatchSchedule(state),
    )
}

/// Borrow the two histories under the same lock as stake and quorum admission.
/// The first lookup at 0x595cb67 can fail before the second at 0x595cbb5.
pub struct ExecutionProposers<'a>(pub &'a peer_sync::NvExecution<peer_sync::NvProposers>);

impl BlockProposerProvider for ExecutionProposers<'_> {
    type Error = node115_consensus::ProposerError;

    fn proposer_for_block(&self, selected: u64, query: u64) -> Result<[u8; 20], Self::Error> {
        use node115_consensus::{
            ProposerError, jailed_validators_query_round,
            nested_certificate::stake::StakeMap, select_proposer,
        };

        let stakes = &self.0.history;
        let proposers = &self.0.proposers;
        let (round, warn) =
            jailed_validators_query_round(stakes.base, stakes.execution, proposers.base, query);
        if warn {
            stakes.warnings.set(stakes.warnings.get().wrapping_add(1));
        }
        let (_, jailed) = proposers
            .jailed
            .range(..=round)
            .next_back()
            .ok_or(ProposerError::MissingHistory)?;
        let set = stakes.lookup(query).ok_or(ProposerError::MissingHistory)?;
        let weights: Vec<_> = match &set.stakes {
            StakeMap::Tree(map) => map.iter().map(|(&key, &weight)| (key, weight)).collect(),
            StakeMap::Ring { rows, head, len } => {
                if *len > rows.len() || (*head >= rows.len() && *head != 0) {
                    return Err(ProposerError::InvalidSnapshot);
                }
                let (front, tail) = rows.split_at(*head);
                tail.iter()
                    .chain(front)
                    .take(*len)
                    .map(|row| (row.key, row.weight))
                    .collect()
            }
        };
        let blocked: Vec<_> = jailed.iter().copied().collect();
        let extra: Vec<_> = proposers.extra_members.iter().copied().collect();
        select_proposer(&blocked, &extra, &weights, selected)
    }
}

/// Verifier callback for forward_client_blocks paired with apply_execution_state.
pub fn verify_execution(
    batch: &[Client],
    last: u64,
    state: &peer_sync::NvExecution<peer_sync::NvProposers>,
) -> Result<(), GossipBatchError<node115_consensus::ProposerError>> {
    verify_client_batch(
        batch,
        last,
        &state.context,
        &state.history,
        &ExecutionProposers(state),
    )
}

/// Strictly decode a `#115` `GossipRpcResponse::ClientBlocks` wire payload
/// (`0x5aac7c0` / `0x5824f20` + `0x4de6470`/`0x4dbf950` voter normalization)
/// and verify its Quorum Certificates, proposer signatures, attachments, and
/// `CommitProof` against `state` before any execution.
pub fn decode_and_verify_client_blocks(
    wire_reply: &[u8],
    limit: u64,
    last_send_round: u64,
    state: &peer_sync::NvExecution<peer_sync::NvProposers>,
) -> Result<Vec<Client>, crate::client_block_sync::ClientBlockSyncError> {
    crate::client_block_sync::verify_client_blocks_wire(
        wire_reply,
        limit,
        last_send_round,
        None,
        state,
    )
    .map(|(clients, _)| clients)
}
