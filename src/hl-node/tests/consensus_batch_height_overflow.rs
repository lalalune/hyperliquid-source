use bincode_fork::{ByteVec, encode_to_vec, standard};
use hl_node::engine::{NodeBlock, StrictConsensusHook};
use node_runtime::error::NodeError;
use node_runtime::peer_sync::ConsensusHook;

fn encode_block(height: u64, round: u64) -> ByteVec {
    let blk = NodeBlock {
        height,
        round,
        proposer_id: 0,
        tx_payload: Vec::new(),
        evm_kvs_writes: Vec::new(),
    };
    ByteVec(encode_to_vec(&blk, standard()).unwrap())
}

#[test]
fn verify_client_block_batch_rejects_height_overflow_without_panicking() {
    let blocks = [encode_block(u64::MAX, 1), encode_block(0, 2)];
    let res = StrictConsensusHook.verify_client_block_batch(u64::MAX, &blocks);
    assert!(
        matches!(res, Err(NodeError::QueryClientBlocks(_))),
        "expected QueryClientBlocks error on u64::MAX + 1 overflow, got: {res:?}"
    );
}
