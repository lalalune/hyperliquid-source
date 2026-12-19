use std::sync::Arc;
use alloy_eips::{BlockId, BlockNumberOrTag};
use alloy_primitives::{Address, Bytes, B256, U256, U64};
use alloy_rpc_types_eth::{state::StateOverride, FeeHistory,  BlockOverrides, Filter, Index, TransactionRequest};
use alloy_serde::JsonStorageKey;
use jsonrpsee::{core::{async_trait, RpcResult}, proc_macros::rpc, Extensions};
use std::hint::black_box;

#[derive(Clone, serde::Serialize)]
pub struct Tx { price: Option<u128>, rest: Vec<u64>, pad: [[u64; 21]; 3] }
#[derive(Clone, serde::Serialize)]
pub struct Receipt { price: Option<u128>, rest: Vec<u64>, pad: [[u64; 32]; 2] }
#[derive(Clone, serde::Serialize)]
pub struct Block { k: Option<u64>, a: [u64; 2], b: [[u64; 29]; 4] }
#[derive(Clone, serde::Serialize)]
#[repr(u32)]
pub enum Kind { A, B }
#[derive(Clone, serde::Serialize)]
pub struct Log { a: Vec<u64> }

#[rpc(server)]
trait EthApi {
    #[method(name = "eth_blockNumber")]
    fn block_number(&self) -> RpcResult<U64>;
    #[method(name = "eth_call")]
    async fn call(&self, request: TransactionRequest, block_id: Option<BlockId>, state_overrides: Option<StateOverride>, block_overrides: Option<Box<BlockOverrides>>) -> RpcResult<Bytes>;
    #[method(name = "eth_chainId")]
    fn chain_id(&self) -> RpcResult<U64>;
    #[method(name = "eth_estimateGas")]
    async fn estimate_gas(&self, request: TransactionRequest, block_id: Option<BlockId>, state_override: Option<StateOverride>) -> RpcResult<U256>;
    #[method(name = "eth_feeHistory", with_extensions)]
    async fn fee_history(&self, block_count: U64, newest_block: BlockNumberOrTag, reward_percentiles: Option<Vec<f64>>) -> RpcResult<FeeHistory>;
    #[method(name = "eth_gasPrice")]
    fn gas_price(&self) -> RpcResult<U64>;
    #[method(name = "eth_getBalance")]
    fn balance(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U256>;
    #[method(name = "eth_getBlockByHash", with_extensions)]
    async fn block_by_hash(&self, hash: B256, full: bool) -> RpcResult<Option<Block>>;
    #[method(name = "eth_getBlockByNumber", with_extensions)]
    async fn block_by_number(&self, number: BlockNumberOrTag, full: bool) -> RpcResult<Option<Block>>;
    #[method(name = "eth_getBlockReceipts", with_extensions)]
    async fn block_receipts(&self, block_id: BlockId) -> RpcResult<Option<Vec<Receipt>>>;
    #[method(name = "eth_getBlockTransactionCountByHash", with_extensions)]
    async fn count_by_hash(&self, hash: B256) -> RpcResult<Option<U256>>;
    #[method(name = "eth_getBlockTransactionCountByNumber", with_extensions)]
    async fn count_by_number(&self, number: BlockNumberOrTag) -> RpcResult<Option<U256>>;
    #[method(name = "eth_getCode")]
    fn code(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<Bytes>;
    #[method(name = "eth_getLogs", with_extensions)]
    async fn logs(&self, filter: Filter) -> RpcResult<Vec<Log>>;
    #[method(name = "eth_getStorageAt")]
    fn storage_at(&self, address: Address, index: JsonStorageKey, block_id: Option<BlockId>) -> RpcResult<B256>;
    #[method(name = "eth_getTransactionByBlockHashAndIndex", with_extensions)]
    async fn tx_by_hash_index(&self, hash: B256, index: Index) -> RpcResult<Option<Tx>>;
    #[method(name = "eth_getTransactionByBlockNumberAndIndex", with_extensions)]
    async fn tx_by_number_index(&self, number: BlockNumberOrTag, index: Index) -> RpcResult<Option<Tx>>;
    #[method(name = "eth_getTransactionByHash", with_extensions)]
    async fn tx_by_hash(&self, hash: B256) -> RpcResult<Option<Tx>>;
    #[method(name = "eth_getTransactionCount")]
    fn transaction_count(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U64>;
    #[method(name = "eth_getTransactionReceipt", with_extensions)]
    async fn receipt(&self, hash: B256) -> RpcResult<Option<Receipt>>;
    #[method(name = "eth_maxPriorityFeePerGas")]
    fn priority_fee(&self) -> RpcResult<U256>;
    #[method(name = "eth_syncing")]
    fn syncing(&self) -> RpcResult<bool>;
    #[method(name = "eth_bigBlockGasPrice")]
    fn big_block_gas_price(&self) -> RpcResult<U64>;
    #[method(name = "eth_getSystemTxsByBlockHash", with_extensions)]
    async fn system_by_hash(&self, hash: B256) -> RpcResult<Option<Vec<Log>>>;
    #[method(name = "eth_getSystemTxsByBlockNumber", with_extensions)]
    async fn system_by_number(&self, number: BlockNumberOrTag) -> RpcResult<Option<Vec<Log>>>;
    #[method(name = "eth_usingBigBlocks")]
    fn using_big_blocks(&self, address: Address) -> RpcResult<bool>;
}
pub struct Pending(u64);
impl Drop for Pending {
    fn drop(&mut self) { if black_box(self.0) == 1 { panic!("release") } black_box(&mut self.0); }
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain { A, B, C }
pub struct ChainConfig { pad: [u64; 113], chain_id: U64 }
#[inline(never)]
pub fn chain_config(chain: Chain) -> &'static Box<ChainConfig> { black_box(chain); black_box(None).unwrap() }
pub struct SA(u64);
pub struct SB(u64);
#[derive(Default)]
struct X { v1: Vec<String>, v2: Vec<String>, v3: Vec<String>, w: [u64; 6] }
#[derive(Default)]
struct Y { v: [Vec<String>; 4], w: [[u64; 32]; 3] }
struct Server { a: Arc<SA>, x: X, b: Arc<SB>, y: Y, chain: Chain }
const _: () = assert!(std::mem::size_of::<Server>() == 0x3f0 && std::mem::offset_of!(Server, chain) == 0x3e8
    && std::mem::offset_of!(Server, a) == 0x3d8 && std::mem::offset_of!(Server, b) == 0x3e0
    && std::mem::offset_of!(Server, x) == 0 && std::mem::offset_of!(Server, y) == 0x78);
impl Server {
    #[inline(never)]
    fn big_blocks(&self, address: Address) -> bool { black_box((self, address)); if black_box(false) { panic!() } black_box(true) }
}
#[rpc(server)]
trait NetApi {
    #[method(name = "net_version")]
    fn net_version(&self) -> RpcResult<String>;
}
struct Net(Chain);
impl NetApiServer for Net { fn net_version(&self) -> RpcResult<String> { Ok(chain_config(self.0).chain_id.to::<u64>().to_string()) } }
#[rpc(server)]
trait Web3Api {
    #[method(name = "web3_clientVersion")]
    fn client_version(&self) -> String;
}
struct Web3(Chain);
impl std::fmt::Display for Chain { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(black_box("chain")) } }
impl Web3ApiServer for Web3 { fn client_version(&self) -> String { format!("hyperliquid evm {}", self.0) } }
macro_rules! body {
    ($n:literal, $($a:expr),*) => {{
        let pad = [0u64; $n];
        let g = Pending(black_box(0));
        black_box(($($a,)* &pad));
        core::future::pending::<()>().await;
        black_box((&g.0, &pad));
        black_box(Err(jsonrpsee::types::ErrorObject::borrowed(1, "", None)))
    }};
}
#[async_trait]
impl EthApiServer for Server {
    fn block_number(&self) -> RpcResult<U64> { self.h_block_number() }
    async fn call(&self, request: TransactionRequest, block_id: Option<BlockId>, state_overrides: Option<StateOverride>, block_overrides: Option<Box<BlockOverrides>>) -> RpcResult<Bytes> {
        // `pad` is live across both suspension points, so rustc promotes it into the
        // coroutine prefix, between the request and the other arguments.
        let pad = [0u64; 204];
        black_box((self, request, block_id, state_overrides, block_overrides, &pad));
        core::future::pending::<()>().await;
        black_box(&pad);
        core::future::pending::<()>().await;
        black_box(&pad);
        black_box(Err(jsonrpsee::types::ErrorObject::borrowed(1, "", None)))
    }
    fn chain_id(&self) -> RpcResult<U64> { Ok(chain_config(self.chain).chain_id) }
    async fn estimate_gas(&self, request: TransactionRequest, block_id: Option<BlockId>, state_override: Option<StateOverride>) -> RpcResult<U256> { body!(202, self, request, block_id, state_override) }
    async fn fee_history(&self, ext: &Extensions, block_count: U64, newest_block: BlockNumberOrTag, reward_percentiles: Option<Vec<f64>>) -> RpcResult<FeeHistory> { body!(85, self, ext, block_count, newest_block, reward_percentiles) }
    fn gas_price(&self) -> RpcResult<U64> { self.h_gas_price() }
    fn balance(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U256> { self.h_balance(address, block_id) }
    async fn block_by_hash(&self, ext: &Extensions, hash: B256, full: bool) -> RpcResult<Option<Block>> { body!(61, self, ext, hash, full) }
    async fn block_by_number(&self, ext: &Extensions, number: BlockNumberOrTag, full: bool) -> RpcResult<Option<Block>> { body!(52, self, ext, number, full) }
    async fn block_receipts(&self, ext: &Extensions, block_id: BlockId) -> RpcResult<Option<Vec<Receipt>>> { body!(55, self, ext, block_id) }
    async fn count_by_hash(&self, ext: &Extensions, hash: B256) -> RpcResult<Option<U256>> { body!(61, self, ext, hash) }
    async fn count_by_number(&self, ext: &Extensions, number: BlockNumberOrTag) -> RpcResult<Option<U256>> { body!(52, self, ext, number) }
    fn code(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<Bytes> { self.h_code(address, block_id) }
    async fn logs(&self, ext: &Extensions, filter: Filter) -> RpcResult<Vec<Log>> { body!(189, self, ext, filter) }
    fn storage_at(&self, address: Address, index: JsonStorageKey, block_id: Option<BlockId>) -> RpcResult<B256> { self.h_storage_at(address, index, block_id) }
    async fn tx_by_hash_index(&self, ext: &Extensions, hash: B256, index: Index) -> RpcResult<Option<Tx>> { body!(64, self, ext, hash, index) }
    async fn tx_by_number_index(&self, ext: &Extensions, number: BlockNumberOrTag, index: Index) -> RpcResult<Option<Tx>> { body!(54, self, ext, number, index) }
    async fn tx_by_hash(&self, ext: &Extensions, hash: B256) -> RpcResult<Option<Tx>> { body!(63, self, ext, hash) }
    fn transaction_count(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U64> { self.h_transaction_count(address, block_id) }
    async fn receipt(&self, ext: &Extensions, hash: B256) -> RpcResult<Option<Receipt>> { body!(56, self, ext, hash) }
    fn priority_fee(&self) -> RpcResult<U256> { Ok(U256::ZERO) }
    fn syncing(&self) -> RpcResult<bool> { Ok(false) }
    fn big_block_gas_price(&self) -> RpcResult<U64> { self.h_big_block_gas_price() }
    async fn system_by_hash(&self, ext: &Extensions, hash: B256) -> RpcResult<Option<Vec<Log>>> { body!(64, self, ext, hash) }
    async fn system_by_number(&self, ext: &Extensions, number: BlockNumberOrTag) -> RpcResult<Option<Vec<Log>>> { body!(54, self, ext, number) }
    fn using_big_blocks(&self, address: Address) -> RpcResult<bool> { Ok(self.big_blocks(address)) }
}
pub fn entry() -> jsonrpsee::Methods {
    let mut m = Server { a: Arc::new(SA(black_box(1))), x: black_box(X::default()), b: Arc::new(SB(black_box(2))), y: black_box(Y::default()), chain: black_box(Chain::A) }.into_rpc();
    m.merge(Net(black_box(Chain::B)).into_rpc()).unwrap();
    m.merge(Web3(black_box(Chain::C)).into_rpc()).unwrap();
    black_box(jsonrpsee::RpcModule::new(black_box(String::new())));
    m.into()
}

#[path = "filler.rs"]
mod fill0;
#[path = "filler.rs"]
mod fill1;
#[path = "filler.rs"]
mod fill2;
#[path = "filler.rs"]
mod fill3;
#[path = "filler.rs"]
mod fill4;
#[path = "filler.rs"]
mod fill5;
#[path = "filler.rs"]
mod fill6;
#[path = "filler.rs"]
mod fill7;
#[path = "filler.rs"]
mod fill8;
#[path = "filler.rs"]
mod fill9;
#[path = "filler.rs"]
mod fill10;
#[path = "filler.rs"]
mod fill11;
pub fn owned(c: i32, m: &str, d: String) { black_box(jsonrpsee::types::ErrorObject::owned(c, m, Some(d))); }
pub fn fillers() { owned(black_box(1), black_box("a"), black_box(String::new())); owned(black_box(2), black_box("ab"), black_box(String::new())); let mut a = [0u64; 8]; fill0::f(&mut a); fill1::f(&mut a); fill2::f(&mut a); fill3::f(&mut a); fill4::f(&mut a); fill5::f(&mut a); fill6::f(&mut a); fill7::f(&mut a); fill8::f(&mut a); fill9::f(&mut a); fill10::f(&mut a); fill11::f(&mut a); }

macro_rules! junk { ($($n:ident)*) => { $(
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct $n { a: Option<u64>, b: Vec<u32>, c: String, d: Option<Vec<f64>>, e: [u8; 7] }
)*
pub fn junk() { $(
    black_box(serde_json::from_str::<$n>(black_box("")).is_ok());
    black_box(jsonrpsee::MethodResponse::response::<$n>(jsonrpsee::types::Id::Null, black_box(None::<jsonrpsee::ResponsePayload<$n>>).unwrap(), 7));
)* }
} }
junk!(J0 J1 J2 J3 J4 J5 J6 J7 J8 J9 J10 J11 J12 J13 J14 J15 J16 J17 J18 J19 J20 J21 J22 J23 J24 J25 J26 J27 J28 J29 J30 J31 J32 J33 J34 J35 J36 J37 J38 J39);

fn more<T: Clone + serde::Serialize + 'static>() {
    black_box(jsonrpsee::MethodResponse::response::<T>(jsonrpsee::types::Id::Null, black_box(None::<jsonrpsee::ResponsePayload<T>>).unwrap(), 7));
}
macro_rules! arrays { ($t:ty: $($n:literal)*) => { $( more::<[$t; $n]>(); )* } }
pub fn more_responses() {
    more::<Vec<Log>>();
    more::<FeeHistory>();
    more::<Option<Vec<Receipt>>>();
    more::<U256>();
    more::<Bytes>();
    more::<B256>();
    more::<U64>();
    more::<bool>();
    more::<String>();
    more::<Option<U256>>();
    more::<Option<Block>>();
    more::<Option<Tx>>();
    more::<Option<Receipt>>();
    more::<Option<Vec<Log>>>();
    arrays!(u64: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
    arrays!(u32: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
    arrays!(u16: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32);
}
impl Server {
    #[inline(never)]
    fn h_block_number(&self) -> RpcResult<U64> { black_box((self, 0)); if black_box(false) { panic!() } black_box(Err(jsonrpsee::types::ErrorObject::borrowed(265, "", None))) }
    #[inline(never)]
    fn h_gas_price(&self) -> RpcResult<U64> { black_box((self, 0)); if black_box(false) { panic!() } black_box(Err(jsonrpsee::types::ErrorObject::borrowed(377, "", None))) }
    #[inline(never)]
    fn h_balance(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U256> { black_box((self, address, block_id)); if black_box(false) { panic!() } black_box(Err(jsonrpsee::types::ErrorObject::borrowed(571, "", None))) }
    #[inline(never)]
    fn h_code(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<Bytes> { black_box((self, address, block_id)); if black_box(false) { panic!() } black_box(Err(jsonrpsee::types::ErrorObject::borrowed(551, "", None))) }
    #[inline(never)]
    fn h_storage_at(&self, address: Address, index: JsonStorageKey, block_id: Option<BlockId>) -> RpcResult<B256> { black_box((self, address, index, block_id)); if black_box(false) { panic!() } black_box(Err(jsonrpsee::types::ErrorObject::borrowed(918, "", None))) }
    #[inline(never)]
    fn h_transaction_count(&self, address: Address, block_id: Option<BlockId>) -> RpcResult<U64> { black_box((self, address, block_id)); if black_box(false) { panic!() } black_box(Err(jsonrpsee::types::ErrorObject::borrowed(650, "", None))) }
    #[inline(never)]
    fn h_big_block_gas_price(&self) -> RpcResult<U64> { black_box((self, 0)); if black_box(false) { panic!() } black_box(Err(jsonrpsee::types::ErrorObject::borrowed(443, "", None))) }
}
