//! Harness (MIT): the eth_sendRawTransaction write-forwarder RPC trait of node 115, expanded by the
//! published jsonrpsee 0.26.1 macro in a crate named evm_rpc (module evm_write_forwarder, as the
//! node's panic locations name it). The method body is an opaque placeholder.

mod evm_write_forwarder {
    use alloy_primitives::Bytes;
    use jsonrpsee::{core::{async_trait, RpcResult}, proc_macros::rpc};
    use std::hint::black_box;
    #[rpc(server, namespace = "eth")]
    pub trait WriteRpc {
        #[method(name = "sendRawTransaction")]
        async fn send_raw_transaction(&self, bytes: Bytes) -> RpcResult<serde_json::Value>;
    }
    pub struct Fwd(pub u64);
    #[async_trait]
    impl WriteRpcServer for Fwd {
        async fn send_raw_transaction(&self, a: Bytes) -> RpcResult<serde_json::Value> { black_box((self.0, a)); panic!() }
    }
    pub fn fwd_module(n: u64) -> jsonrpsee::RpcModule<Fwd> { Fwd(n).into_rpc() }
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(evm_write_forwarder::fwd_module(std::env::args().count() as u64)); }
