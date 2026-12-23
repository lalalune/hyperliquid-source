// eth_call / eth_estimateGas parameter decoding only (state-override readers).
use alloy_eips::BlockId;
use alloy_primitives::{Bytes, U256};
use alloy_rpc_types_eth::{state::StateOverride, BlockOverrides, TransactionRequest};
use jsonrpsee::{core::{async_trait, RpcResult}, proc_macros::rpc};
use std::{future::Future, hint::black_box, pin::Pin};

#[rpc(server, namespace = "eth")]
pub trait EvmRpc {
    #[method(name = "call")]
    async fn call(&self, request: TransactionRequest, block_id: Option<BlockId>, state_overrides: Option<StateOverride>, block_overrides: Option<Box<BlockOverrides>>) -> RpcResult<Bytes>;
    #[method(name = "estimateGas")]
    async fn estimate_gas(&self, request: TransactionRequest, block_id: Option<BlockId>, state_override: Option<StateOverride>) -> RpcResult<U256>;
}

pub struct Server(u64);
type Later<T> = Pin<Box<dyn Future<Output = RpcResult<T>> + Send>>;
#[inline(never)]
fn later<T, A>(s: &Server, a: A) -> Later<T> { black_box((s, a)); panic!() }

#[async_trait]
impl EvmRpcServer for Server {
    async fn call(&self, a: TransactionRequest, b: Option<BlockId>, c: Option<StateOverride>, d: Option<Box<BlockOverrides>>) -> RpcResult<Bytes> { later(self, (a, b, c, d)).await }
    async fn estimate_gas(&self, a: TransactionRequest, b: Option<BlockId>, c: Option<StateOverride>) -> RpcResult<U256> { later(self, (a, b, c)).await }
}
pub fn module(n: u64) -> jsonrpsee::RpcModule<Server> { Server(n).into_rpc() }
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(module(std::env::args().count() as u64)); }
