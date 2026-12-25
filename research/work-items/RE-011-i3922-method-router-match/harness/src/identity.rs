//! net_version and web3_clientVersion. MIT.
use crate::evm_rpc::Chain;
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use std::hint::black_box;

#[rpc(server)]
pub trait NetApi {
    #[method(name = "net_version")]
    fn net_version(&self) -> RpcResult<String>;
}
pub struct Net(pub Chain);
impl NetApiServer for Net {
    fn net_version(&self) -> RpcResult<String> {
        Ok((black_box(self.0 as u64) + 990).to_string())
    }
}

#[rpc(server)]
pub trait Web3Api {
    #[method(name = "web3_clientVersion")]
    fn client_version(&self) -> String;
}
pub struct Web3(pub Chain);
impl Web3ApiServer for Web3 {
    fn client_version(&self) -> String {
        format!("hyperliquid evm {}", self.0)
    }
}

ballast!(0 1 2 3 4 5 6 7);
