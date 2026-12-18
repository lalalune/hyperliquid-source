//! Retain two Alloy accessors for the node envelope. MIT.
use alloy_consensus::{EthereumTxEnvelope, TxEip4844};
type NodeTx = EthereumTxEnvelope<TxEip4844>;
const _: () = assert!(size_of::<NodeTx>() == 336);
fn main() {
    use alloy_consensus::{transaction::RlpEcdsaEncodableTx, TxEip1559, TxEip2930, TxEip7702};
    std::hint::black_box([
        TxEip1559::tx_hash as *const (),
        TxEip2930::tx_hash as *const (),
        TxEip4844::tx_hash as *const (),
        TxEip7702::tx_hash as *const (),
    ]);
    std::hint::black_box(NodeTx::tx_hash as *const ());
    std::hint::black_box(NodeTx::hash as *const ());
}
