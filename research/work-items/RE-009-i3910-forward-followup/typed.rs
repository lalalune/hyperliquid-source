// Mirrors the signed envelope and cached header of the archive admission reader.
// The projection retains the wire-conversion boundary of the serializer probe.
use alloy_consensus::{BlockBody, EthereumTxEnvelope, Header, TxEip4844};
use once_cell::sync::OnceCell;
use signed_primitives::B256;

pub type TransactionRecord = EthereumTxEnvelope<TxEip4844>;

#[derive(Clone)]
#[repr(C)]
pub struct NodeBlock {
    pub header: Header,
    hash: OnceCell<B256>,
    body: BlockBody<TransactionRecord>,
}
