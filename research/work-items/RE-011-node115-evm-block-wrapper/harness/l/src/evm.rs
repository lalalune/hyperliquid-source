use alloy_primitives::{Address, Bytes, B256, U256};
use serde::{Serialize, Serializer};
use std::collections::BTreeMap;
pub use evm_ser_wire::*;
mod m_evmblock {
use super::*;

pub struct EvmBlock(pub NodeBlock);
impl Clone for EvmBlock {
    fn clone(&self) -> Self { EvmBlock(clone_out_of_line(&self.0)) }
}
#[inline(never)]
fn clone_out_of_line<T: Clone>(t: &T) -> T { t.clone() }
}
pub use m_evmblock::*;
mod m_evmblockwire {
use super::*;
#[derive(Serialize)]
pub enum EvmBlockWire { Reth115(SealedBlockWire) }
impl From<EvmBlock> for EvmBlockWire { fn from(b: EvmBlock) -> Self { EvmBlockWire::Reth115(b.0.into()) } }
impl Serialize for EvmBlock {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { EvmBlockWire::from(self.clone()).serialize(s) }
}
}
pub use m_evmblockwire::*;
mod m_transaction {
use super::*;
#[derive(Clone)]
pub struct Transaction(pub NodeTx);
impl Serialize for Transaction {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { TxWire::from(self.0.clone()).serialize(s) }
}
}
pub use m_transaction::*;
mod m_txtype {
use super::*;
#[derive(Serialize)]
pub enum TxType { Legacy, Eip2930, Eip1559, Eip4844, Eip7702 }
}
pub use m_txtype::*;
mod m_log {
use super::*;
#[derive(Serialize)]
pub struct Log { pub address: Address, pub topics: Vec<B256>, pub data: Bytes }
}
pub use m_log::*;
mod m_receipt {
use super::*;
#[derive(Serialize)]
pub struct Receipt { pub tx_type: TxType, pub success: bool, pub cumulative_gas_used: u64, pub logs: Vec<Log> }
}
pub use m_receipt::*;
mod m_systemtx {
use super::*;
#[derive(Serialize)]
pub struct TxPeer { pub tx: Transaction, pub other: Transaction, pub from: Option<Address> }
#[derive(Serialize)]
pub struct SystemTx { pub tx: Transaction, pub receipt: Option<Receipt>, pub from: Option<Address> }
}
pub use m_systemtx::*;
mod m_readprecompileinput {
use super::*;
#[derive(Serialize)]
pub struct InputPeer { pub input: Bytes, pub other: Bytes, pub gas_limit: u64 }
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadPrecompileInput { pub input: Bytes, pub gas_limit: u64 }
}
pub use m_readprecompileinput::*;
mod m_readprecompileresult {
use super::*;
#[derive(Serialize)]
pub struct ResultPeer { pub bytes: Bytes, pub other: Bytes, pub gas_used: u64 }
#[derive(Serialize)]
pub enum ReadPrecompileResult { Ok { gas_used: u64, bytes: Bytes }, OutOfGas, Error, UnexpectedError }
}
pub use m_readprecompileresult::*;
mod m_l1map {
use super::*;
pub struct L1Map<K, V> { pub map: BTreeMap<K, V>, pub tag: u64 }
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_seq(&self.map) }
}
}
pub use m_l1map::*;
mod m_blockandreceipts {
use super::*;
#[derive(Serialize)]
pub struct BlockAndReceipts {
    pub block: EvmBlock,
    pub receipts: Vec<Receipt>,
    pub system_txs: Vec<SystemTx>,
    pub read_precompile_calls: L1Map<Address, Vec<(ReadPrecompileInput, ReadPrecompileResult)>>,
    pub highest_precompile_address: Option<Address>,
}
}
pub use m_blockandreceipts::*;
mod m_destinationchainid {
use super::*;
#[derive(Serialize)]
pub struct DestinationChainId(pub u32);
}
pub use m_destinationchainid::*;
mod m_nonce {
use super::*;
#[derive(Serialize)]
pub struct Nonce(pub u64);
}
pub use m_nonce::*;
mod m_sendtoevmdata {
use super::*;
#[derive(Serialize)]
pub struct DataPeer { pub data: Bytes, pub other: Bytes, pub to: B256, pub also: B256 }
#[derive(Serialize)]
pub struct SendToEvmData { pub destination_recipient: B256, pub destination_chain_id: DestinationChainId, pub gas_limit: u64, pub nonce: Nonce, pub data: Bytes }
}
pub use m_sendtoevmdata::*;
mod m_l1toevmerc20transfer {
use super::*;
#[derive(Serialize)]
pub struct L1ToEvmErc20Transfer { pub token: u64, pub system_address: Address, pub contract: Address, pub wei: U256, pub user: Address, pub send_to_evm_data: Option<SendToEvmData> }
}
pub use m_l1toevmerc20transfer::*;
mod m_l1toevmnativetokentransfer {
use super::*;
#[derive(Serialize)]
pub struct L1ToEvmNativeTokenTransfer { pub wei: U256, pub user: Address }
}
pub use m_l1toevmnativetokentransfer::*;
mod m_rows {
use super::*;

#[derive(Serialize)]
pub struct Rows<'a>(pub &'a str, pub &'a BlockAndReceipts, pub &'a [L1ToEvmErc20Transfer], pub &'a [L1ToEvmNativeTokenTransfer]);
}
pub use m_rows::*;

#[derive(Serialize)]
pub struct Peers(pub InputPeer, pub ResultPeer, pub TxPeer, pub DataPeer);
