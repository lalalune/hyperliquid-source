// The evm-rpc server trait of node 115, expanded by the public jsonrpsee macro.
use alloy_eips::{BlockId, BlockNumberOrTag};
use alloy_primitives::{Address, Bytes, B256, U256, U64};
use alloy_rpc_types_eth::{state::StateOverride, Block, BlockOverrides, FeeHistory, Filter, Index, Log, SyncStatus, Transaction, TransactionReceipt, TransactionRequest};
use alloy_serde::JsonStorageKey;
use jsonrpsee::{core::{async_trait, RpcResult}, proc_macros::rpc};
use std::{future::Future, hint::black_box, pin::Pin};

#[rpc(server, namespace = "eth")]
pub trait EvmRpc {
    #[method(name = "blockNumber")]
    fn block_number(&self) -> RpcResult<U256>;
    #[method(name = "call")]
    async fn call(&self, request: TransactionRequest, block_id: Option<BlockId>, state_overrides: Option<StateOverride>, block_overrides: Option<Box<BlockOverrides>>) -> RpcResult<Bytes>;
    #[method(name = "chainId")]
    fn chain_id(&self) -> RpcResult<Option<U64>>;
    #[method(name = "estimateGas")]
    async fn estimate_gas(&self, request: TransactionRequest, block_id: Option<BlockId>, state_override: Option<StateOverride>) -> RpcResult<U256>;
    #[method(name = "feeHistory")]
    async fn fee_history(&self, block_count: U64, newest_block: BlockNumberOrTag, reward_percentiles: Option<Vec<f64>>) -> RpcResult<FeeHistory>;
    #[method(name = "gasPrice")]
    fn gas_price(&self) -> RpcResult<U256>;
    #[method(name = "getBalance")]
    fn balance(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U256>;
    #[method(name = "getBlockByHash")]
    async fn block_by_hash(&self, hash: B256, full: bool) -> RpcResult<Option<Block>>;
    #[method(name = "getBlockByNumber")]
    async fn block_by_number(&self, number: BlockNumberOrTag, full: bool) -> RpcResult<Option<Block>>;
    #[method(name = "getBlockReceipts")]
    async fn block_receipts(&self, block_id: BlockId) -> RpcResult<Option<Vec<TransactionReceipt>>>;
    #[method(name = "getBlockTransactionCountByHash")]
    async fn block_transaction_count_by_hash(&self, hash: B256) -> RpcResult<Option<U256>>;
    #[method(name = "getBlockTransactionCountByNumber")]
    async fn block_transaction_count_by_number(&self, number: BlockNumberOrTag) -> RpcResult<Option<U256>>;
    #[method(name = "getCode")]
    fn get_code(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<Bytes>;
    #[method(name = "getLogs")]
    async fn logs(&self, filter: Filter) -> RpcResult<Vec<Log>>;
    #[method(name = "getStorageAt")]
    fn storage_at(&self, address: Address, index: JsonStorageKey, block_id: Option<BlockId>) -> RpcResult<B256>;
    #[method(name = "getTransactionByBlockHashAndIndex")]
    async fn transaction_by_block_hash_and_index(&self, hash: B256, index: Index) -> RpcResult<Option<Transaction>>;
    #[method(name = "getTransactionByBlockNumberAndIndex")]
    async fn transaction_by_block_number_and_index(&self, number: BlockNumberOrTag, index: Index) -> RpcResult<Option<Transaction>>;
    #[method(name = "getTransactionByHash")]
    async fn transaction_by_hash(&self, hash: B256) -> RpcResult<Option<Transaction>>;
    #[method(name = "getTransactionCount")]
    fn transaction_count(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U256>;
    #[method(name = "getTransactionReceipt")]
    async fn transaction_receipt(&self, hash: B256) -> RpcResult<Option<TransactionReceipt>>;
    #[method(name = "maxPriorityFeePerGas")]
    fn max_priority_fee_per_gas(&self) -> RpcResult<U256>;
    #[method(name = "syncing")]
    fn syncing(&self) -> RpcResult<SyncStatus>;
    #[method(name = "bigBlockGasPrice")]
    fn big_block_gas_price(&self) -> RpcResult<U256>;
    #[method(name = "getSystemTxsByBlockHash")]
    async fn system_txs_by_block_hash(&self, hash: B256) -> RpcResult<Option<Vec<Transaction>>>;
    #[method(name = "getSystemTxsByBlockNumber")]
    async fn system_txs_by_block_number(&self, number: BlockNumberOrTag) -> RpcResult<Option<Vec<Transaction>>>;
    #[method(name = "usingBigBlocks")]
    fn using_big_blocks(&self, address: Address) -> RpcResult<bool>;
}

pub struct Server(u64);
#[inline(never)]
fn now<T, A>(s: &Server, a: A) -> RpcResult<T> { black_box((s, a)); panic!() }
type Later<T> = Pin<Box<dyn Future<Output = RpcResult<T>> + Send>>;
#[inline(never)]
fn later<T, A>(s: &Server, a: A) -> Later<T> { black_box((s, a)); panic!() }

#[async_trait]
impl EvmRpcServer for Server {
    fn block_number(&self) -> RpcResult<U256> { now(self, 0u8) }
    async fn call(&self, a: TransactionRequest, b: Option<BlockId>, c: Option<StateOverride>, d: Option<Box<BlockOverrides>>) -> RpcResult<Bytes> { later(self, (a, b, c, d)).await }
    fn chain_id(&self) -> RpcResult<Option<U64>> { now(self, 1u8) }
    async fn estimate_gas(&self, a: TransactionRequest, b: Option<BlockId>, c: Option<StateOverride>) -> RpcResult<U256> { later(self, (a, b, c)).await }
    async fn fee_history(&self, a: U64, b: BlockNumberOrTag, c: Option<Vec<f64>>) -> RpcResult<FeeHistory> { later(self, (a, b, c)).await }
    fn gas_price(&self) -> RpcResult<U256> { now(self, 2u8) }
    fn balance(&self, a: Address, b: Option<BlockId>) -> RpcResult<U256> { now(self, (a, b)) }
    async fn block_by_hash(&self, a: B256, b: bool) -> RpcResult<Option<Block>> { later(self, (a, b)).await }
    async fn block_by_number(&self, a: BlockNumberOrTag, b: bool) -> RpcResult<Option<Block>> { later(self, (a, b)).await }
    async fn block_receipts(&self, a: BlockId) -> RpcResult<Option<Vec<TransactionReceipt>>> { later(self, a).await }
    async fn block_transaction_count_by_hash(&self, a: B256) -> RpcResult<Option<U256>> { later(self, a).await }
    async fn block_transaction_count_by_number(&self, a: BlockNumberOrTag) -> RpcResult<Option<U256>> { later(self, a).await }
    fn get_code(&self, a: Address, b: Option<BlockId>) -> RpcResult<Bytes> { now(self, (a, b)) }
    async fn logs(&self, a: Filter) -> RpcResult<Vec<Log>> { later(self, a).await }
    fn storage_at(&self, a: Address, b: JsonStorageKey, c: Option<BlockId>) -> RpcResult<B256> { now(self, (a, b, c)) }
    async fn transaction_by_block_hash_and_index(&self, a: B256, b: Index) -> RpcResult<Option<Transaction>> { later(self, (a, b)).await }
    async fn transaction_by_block_number_and_index(&self, a: BlockNumberOrTag, b: Index) -> RpcResult<Option<Transaction>> { later(self, (a, b)).await }
    async fn transaction_by_hash(&self, a: B256) -> RpcResult<Option<Transaction>> { later(self, a).await }
    fn transaction_count(&self, a: Address, b: Option<BlockId>) -> RpcResult<U256> { now(self, (b, a)) }
    async fn transaction_receipt(&self, a: B256) -> RpcResult<Option<TransactionReceipt>> { later(self, a).await }
    fn max_priority_fee_per_gas(&self) -> RpcResult<U256> { now(self, 3u8) }
    fn syncing(&self) -> RpcResult<SyncStatus> { now(self, 4u8) }
    fn big_block_gas_price(&self) -> RpcResult<U256> { now(self, 5u8) }
    async fn system_txs_by_block_hash(&self, a: B256) -> RpcResult<Option<Vec<Transaction>>> { later(self, a).await }
    async fn system_txs_by_block_number(&self, a: BlockNumberOrTag) -> RpcResult<Option<Vec<Transaction>>> { later(self, a).await }
    fn using_big_blocks(&self, a: Address) -> RpcResult<bool> { now(self, a) }
}
pub fn module(n: u64) -> jsonrpsee::RpcModule<Server> { Server(n).into_rpc() }
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod other {
    use std::collections::BTreeMap;
    #[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct K1(pub u64);
    #[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct K2(pub u64);
    #[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)] pub struct K3(pub u64);
    #[inline(never)] pub fn a(s: &str) -> Option<BTreeMap<K1, u32>> { serde_json::from_str(s).ok() }
    #[inline(never)] pub fn b(s: &str) -> Option<BTreeMap<K2, String>> { serde_json::from_str(s).ok() }
    #[inline(never)] pub fn c(s: &str) -> Option<BTreeMap<K3, Vec<u64>>> { serde_json::from_str(s).ok() }
    #[inline(never)] pub fn d(m: BTreeMap<u64, alloy_primitives::B256>) -> u64 { m.into_iter().map(|(k, v)| k ^ v[0] as u64).sum() }
    #[inline(never)] pub fn e(m: BTreeMap<u64, alloy_primitives::B256>) -> usize { m.into_iter().filter(|(k, _)| *k > 7).count() }
}
fn main() { let s = std::env::args().last().unwrap(); std::hint::black_box((other::a(&s), other::b(&s), other::c(&s))); std::hint::black_box((other::d(std::hint::black_box(Default::default())), other::e(std::hint::black_box(Default::default())))); std::hint::black_box(module(std::env::args().count() as u64)); }

