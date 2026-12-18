//! Blocks and transactions as the node stores them.
use alloy_consensus::Header;
use alloy_eips::{eip2930::AccessList, eip4895::Withdrawals};
use alloy_primitives::{Address, Bytes, Signature, TxKind, B256, U256};
use alloy_serde::quantity;
use serde::Serialize;

#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxLegacyWire {
    #[serde(with = "quantity::opt")] pub chain_id: Option<u64>,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity")] pub gas_price: u128,
    #[serde(with = "quantity", rename = "gas")] pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip2930Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity")] pub gas_price: u128,
    #[serde(with = "quantity", rename = "gas")] pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip1559Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas")] pub gas_limit: u64,
    #[serde(with = "quantity")] pub max_fee_per_gas: u128,
    #[serde(with = "quantity")] pub max_priority_fee_per_gas: u128,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip4844Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas")] pub gas_limit: u64,
    #[serde(with = "quantity")] pub max_fee_per_gas: u128,
    #[serde(with = "quantity")] pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    #[serde(with = "quantity")] pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip7702Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas")] pub gas_limit: u64,
    #[serde(with = "quantity")] pub max_fee_per_gas: u128,
    #[serde(with = "quantity")] pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    #[serde(with = "quantity")] pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}
#[derive(Serialize)]
pub enum TransactionWire { Legacy(TxLegacyWire), Eip2930(TxEip2930Wire), Eip1559(TxEip1559Wire), Eip4844(TxEip4844Wire), Eip7702(TxEip7702Wire) }
#[derive(Serialize)]
pub struct TransactionSignedWire { pub signature: Signature, pub transaction: TransactionWire }
#[derive(Serialize)]
pub struct BlockBodyWire { pub transactions: Vec<TransactionSignedWire>, pub ommers: Vec<Header>, pub withdrawals: Option<Withdrawals> }
#[derive(Serialize)]
pub struct SealedHeaderWire { pub hash: B256, pub header: Header }
#[derive(Serialize)]
pub struct SealedBlockWire { pub header: SealedHeaderWire, pub body: BlockBodyWire }


#[derive(Serialize)]
pub enum EvmBlockWire { Reth115(SealedBlockWire) }
