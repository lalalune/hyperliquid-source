//! Connect the gossip Client decoder to the #115 signed-block and QC verifiers.
//! The context, historical stake sets and proposer schedule must belong to
//! the same execution snapshot.

use node_runtime::{
    gossip_rpc::wire::Client,
    peer_sync::{self, ClientBatchError},
};
use node115_consensus::{
    BlockAdmissionError, BlockProposerProvider, BlockRuleError, Context, StakeSetProvider,
    verification_primitives, verify_signed_block,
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

fn verify_snapshot<L: BlockProposerProvider>(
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
