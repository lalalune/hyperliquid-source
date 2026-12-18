//! Node-side records: converted transactions and blocks, block building contexts and the HyperEVM state.
use crate::state::{BucketGuard, L1Map, Time, User, Wei};
use crate::*;
use std::collections::{BTreeSet, VecDeque};

/// One transaction with its signature and lazily filled hash.
pub struct Signed<T> { pub tx: T, pub signature: Signature, pub hash: std::sync::OnceLock<B256> }
impl<T> Signed<T> { fn new(tx: T, signature: Signature) -> Self { Signed { tx, signature, hash: std::sync::OnceLock::new() } } }
/// TransactionWire envelope. The target fills the hash in the out-of-line conversion 0x176d6c0, which is not
/// reconstructed here: this conversion leaves it unset.
#[derive(De)] #[serde(from = "TransactionSignedWire")]
pub enum TransactionSigned { Legacy(Signed<TxLegacyWire>), Eip2930(Signed<TxEip2930Wire>), Eip1559(Signed<TxEip1559Wire>), Eip4844(Signed<TxEip4844Wire>), Eip7702(Signed<TxEip7702Wire>) }
impl From<TransactionSignedWire> for TransactionSigned {
    #[inline(never)]
    fn from(w: TransactionSignedWire) -> Self {
        let g = w.signature;
        match w.transaction {
            TransactionWire::Legacy(t) => Self::Legacy(Signed::new(t, g)),
            TransactionWire::Eip2930(t) => Self::Eip2930(Signed::new(t, g)),
            TransactionWire::Eip1559(t) => Self::Eip1559(Signed::new(t, g)),
            TransactionWire::Eip4844(t) => Self::Eip4844(Signed::new(t, g)),
            TransactionWire::Eip7702(t) => Self::Eip7702(Signed::new(t, g)),
        }
    }
}
/// Stand-in for the node's error enum (112 bytes, 16-byte alignment) returned by the out-of-line conversion 0x41d5d90.
#[derive(Debug)]
pub enum ConvertError { Amounts(u128, u128, u128, u128, u128, u128), Text(String) }
impl std::fmt::Display for ConvertError { #[inline(never)] fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") } }
#[derive(De)] #[serde(try_from = "EvmBlockWire")]
pub struct EvmBlock { pub header: CachedHeader, pub body: BlockBodyWire }
/// Header with its lazily computed hash.
pub struct CachedHeader { pub hash: once_cell::sync::OnceCell<B256>, pub header: Header }
impl TryFrom<EvmBlockWire> for EvmBlock {
    type Error = ConvertError;
    #[inline(never)]
    fn try_from(w: EvmBlockWire) -> Result<Self, ConvertError> {
        let EvmBlockWire::Reth115(block) = w;
        if block.header.header.number == u64::MAX { return Err(ConvertError::Text("block number".to_string())); }
        if block.header.header.gas_used > block.header.header.gas_limit { return Err(ConvertError::Amounts(0, 0, 0, 0, 0, 1)); }
        Ok(EvmBlock { header: CachedHeader { hash: once_cell::sync::OnceCell::with_value(block.header.hash), header: block.header.header }, body: block.body })
    }
}
#[derive(De, Default)]
pub struct Mempool { pub address_to_txs: L1Map<Address, Vec<(Time, TransactionSigned)>>, pub len: usize }
#[derive(De)]
pub enum EvmBlockWire { Reth115(SealedBlockWire) }
#[derive(De)]
pub struct BuildBlockContext { pub mempool: Mempool, pub bucket_guard: BucketGuard, pub latest_block: Option<EvmBlock> }
impl BuildBlockContext {
    /// Empty context whose guard starts now.
    fn every(bucket_millis: u64) -> Self { BuildBlockContext { mempool: Mempool::default(), bucket_guard: BucketGuard::now(bucket_millis), latest_block: None } }
    #[cfg_attr(not(feature = "inline-defaults"), inline(never))] fn small() -> Self { Self::every(2_000) }
    #[cfg_attr(not(feature = "inline-defaults"), inline(never))] fn big() -> Self { Self::every(60_000) }
}
#[derive(De)]
pub enum EvmDbSerde { NoEvmDb {} }
/// Handle to the account database; the checkpoint stores only a marker.
pub struct EvmDb;
impl<'de> Deserialize<'de> for EvmDb {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match EvmDbSerde::deserialize(d)? { EvmDbSerde::NoEvmDb {} => Ok(EvmDb) }
    }
}
#[derive(De)]
pub struct EvmState { pub evm_db: EvmDb, pub block_hashes: L1Map<U256, B256> }
#[derive(De)]
pub struct L1ToEvmNativeTokenTransfer { pub wei: U256, pub user: Address }
#[derive(De, Clone, Copy)] pub struct Token(pub u64);
#[derive(De, Clone, Copy)] pub struct DestinationChainId(pub u32);
#[derive(De, Clone, Copy)] pub struct Nonce(pub u64);
#[derive(De)]
pub struct SendToEvmData { pub destination_recipient: B256, pub destination_chain_id: DestinationChainId, pub gas_limit: u64, pub nonce: Nonce, pub data: Bytes }
#[derive(De)]
pub struct L1ToEvmErc20Transfer {
    pub token: Token, pub system_address: Address, pub contract: Address, pub wei: U256, pub user: Address,
    pub send_to_evm_data: Option<SendToEvmData>,
}
#[derive(De)]
pub struct HyperEvm {
    pub state2: EvmState,
    pub latest_block2: EvmBlock,
    #[serde(default = "BuildBlockContext::small")] pub small_block_context: BuildBlockContext,
    #[serde(default = "BuildBlockContext::big")] pub big_block_context: BuildBlockContext,
    pub is_initialized: bool,
    #[serde(default)] pub l1_to_evm_native_token_queue: Vec<L1ToEvmNativeTokenTransfer>,
    #[serde(default)] pub l1_to_evm_erc20_queue: Vec<L1ToEvmErc20Transfer>,
    #[serde(default)] pub l1_transfers_enabled: bool,
    #[serde(default)] pub disabled_core_writer_actions: BTreeSet<(u8, usize)>,
    #[serde(default)] pub put: L1Map<User, Wei>,
    #[serde(default)] pub ul: bool,
    #[serde(default)] pub ub: U256,
    #[serde(default)] pub ft: VecDeque<L1ToEvmErc20Transfer>,
    #[serde(default)] pub mrb: Option<u64>,
    #[serde(default)] pub dt: bool,
}


/// Event log of one transaction.
#[derive(De)] pub struct LogData { pub topics: Vec<B256>, pub data: Bytes }
pub struct Log<T = LogData> { pub address: Address, pub data: T }
#[derive(De)] #[serde(rename = "Log")] struct LogFlattenDeserializer<T> { address: Address, #[serde(flatten)] data: T }
#[derive(De)] #[serde(rename = "Log")] struct LogUnflattenDeserializer<T> { address: Address, data: T }
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Log<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let LogFlattenDeserializer { address, data } = Deserialize::deserialize(d)?;
            Ok(Self { address, data })
        } else {
            let LogUnflattenDeserializer { address, data } = Deserialize::deserialize(d)?;
            Ok(Self { address, data })
        }
    }
}
#[derive(De, Clone, Copy)] pub enum TxTypeWire { Legacy, Eip2930, Eip1559, Eip4844, Eip7702 }
#[derive(De)] pub struct ReceiptWire { pub tx_type: TxTypeWire, pub success: bool, pub cumulative_gas_used: u64, pub logs: Vec<Log> }
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct ReadPrecompileInput { pub input: Bytes, pub gas_limit: u64 }
#[derive(De)] pub enum ReadPrecompileResult { Ok { gas_used: u64, bytes: Bytes }, OutOfGas, Error, UnexpectedError }
/// Transaction the node itself put into a block.
#[derive(De)] pub struct SystemTxWire { pub tx: TransactionWire, pub receipt: Option<ReceiptWire>, #[serde(default)] pub from: Option<Address> }
/// One archived block with everything needed to execute it again.
#[derive(De)] pub struct EvmArchiveBlock {
    pub block: EvmBlock, pub receipts: Vec<ReceiptWire>, #[serde(default)] pub system_txs: Vec<SystemTxWire>,
    #[serde(default)] pub read_precompile_calls: L1Map<Address, L1Map<ReadPrecompileInput, ReadPrecompileResult>>, pub highest_precompile_address: Option<Address>,
}
