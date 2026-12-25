use alloy_consensus::{Header, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_eips::eip4895::Withdrawals;
use alloy_primitives::{Signature, B256};
use serde::Serialize;
use std::sync::OnceLock;

#[derive(Serialize)]
pub enum Transaction {
    Legacy(TxLegacy),
    Eip2930(TxEip2930),
    Eip1559(TxEip1559),
    Eip4844(TxEip4844),
    Eip7702(TxEip7702),
}
#[derive(Serialize)]
pub struct TransactionSigned {
    #[serde(skip)]
    pub hash: OnceLock<B256>,
    pub signature: Signature,
    pub transaction: Transaction,
}
#[derive(Serialize)]
pub struct BlockBody {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Withdrawals>,
}
#[derive(Serialize)]
pub struct SealedHeader {
    pub hash: B256,
    pub header: Header,
}
#[derive(Serialize)]
pub struct SealedBlock {
    pub header: SealedHeader,
    pub body: BlockBody,
}
#[derive(Serialize)]
pub enum EvmBlock {
    Reth115(SealedBlock),
}
