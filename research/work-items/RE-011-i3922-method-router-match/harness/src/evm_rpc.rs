//! The eth methods. Bodies are models; only the shape of the module builder matters. MIT.
use jsonrpsee::{
    core::{async_trait, RpcResult},
    proc_macros::rpc,
};
use limits::{Limits, Lock, Slot};
use std::{fmt, hint::black_box, sync::Arc};

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}
impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(black_box("chain"))
    }
}
#[derive(Default)]
pub struct Store(u64);

/// 0x78 bytes, passed by reference.
#[derive(Default)]
pub struct Config {
    names: [Slot; 3],
    rest: [u64; 6],
}

#[rpc(server, namespace = "eth")]
pub trait EthApi {
    #[method(name = "blockNumber")]
    fn block_number(&self, text: String) -> RpcResult<String>;
    #[method(name = "chainId")]
    fn chain_id(&self, text: String) -> RpcResult<String>;
    #[method(name = "gasPrice")]
    fn gas_price(&self, text: String) -> RpcResult<String>;
    #[method(name = "getBalance")]
    fn get_balance(&self, text: String) -> RpcResult<String>;
    #[method(name = "getCode")]
    fn get_code(&self, text: String) -> RpcResult<String>;
    #[method(name = "getStorageAt")]
    fn get_storage_at(&self, text: String) -> RpcResult<String>;
    #[method(name = "getTransactionCount")]
    fn get_transaction_count(&self, text: String) -> RpcResult<String>;
    #[method(name = "maxPriorityFeePerGas")]
    fn max_priority_fee_per_gas(&self, text: String) -> RpcResult<String>;
    #[method(name = "syncing")]
    fn syncing(&self, text: String) -> RpcResult<String>;
    #[method(name = "bigBlockGasPrice")]
    fn big_block_gas_price(&self, text: String) -> RpcResult<String>;
    #[method(name = "usingBigBlocks")]
    fn using_big_blocks(&self, text: String) -> RpcResult<String>;
    #[method(name = "call")]
    async fn call(&self, text: String) -> RpcResult<String>;
    #[method(name = "estimateGas")]
    async fn estimate_gas(&self, text: String) -> RpcResult<String>;
    #[method(name = "feeHistory")]
    async fn fee_history(&self, text: String) -> RpcResult<String>;
    #[method(name = "getBlockByHash")]
    async fn get_block_by_hash(&self, text: String) -> RpcResult<String>;
    #[method(name = "getBlockByNumber")]
    async fn get_block_by_number(&self, text: String) -> RpcResult<String>;
    #[method(name = "getBlockReceipts")]
    async fn get_block_receipts(&self, text: String) -> RpcResult<String>;
    #[method(name = "getBlockTransactionCountByHash")]
    async fn get_block_transaction_count_by_hash(&self, text: String) -> RpcResult<String>;
    #[method(name = "getBlockTransactionCountByNumber")]
    async fn get_block_transaction_count_by_number(&self, text: String) -> RpcResult<String>;
    #[method(name = "getLogs")]
    async fn get_logs(&self, text: String) -> RpcResult<String>;
    #[method(name = "getTransactionByBlockHashAndIndex")]
    async fn get_transaction_by_block_hash_and_index(&self, text: String) -> RpcResult<String>;
    #[method(name = "getTransactionByBlockNumberAndIndex")]
    async fn get_transaction_by_block_number_and_index(&self, text: String) -> RpcResult<String>;
    #[method(name = "getTransactionByHash")]
    async fn get_transaction_by_hash(&self, text: String) -> RpcResult<String>;
    #[method(name = "getTransactionReceipt")]
    async fn get_transaction_receipt(&self, text: String) -> RpcResult<String>;
    #[method(name = "getSystemTxsByBlockHash")]
    async fn get_system_txs_by_block_hash(&self, text: String) -> RpcResult<String>;
    #[method(name = "getSystemTxsByBlockNumber")]
    async fn get_system_txs_by_block_number(&self, text: String) -> RpcResult<String>;
}
pub struct Eth {
    pub chain: Chain,
    pub store: Arc<Store>,
    pub config: Config,
    pub calls: Arc<Lock<()>>,
    pub limits: Limits,
}
const _: () = assert!(
    std::mem::size_of::<Eth>() == 0x3f0
        && std::mem::offset_of!(Eth, config) == 0
        && std::mem::offset_of!(Eth, limits) == 0x78
        && std::mem::offset_of!(Eth, store) == 0x3d8
        && std::mem::offset_of!(Eth, calls) == 0x3e0
        && std::mem::offset_of!(Eth, chain) == 0x3e8
        && std::mem::size_of::<Lock<()>>() == 0x2d8
);
#[async_trait]
impl EthApiServer for Eth {
    fn block_number(&self, text: String) -> RpcResult<String> {
        reply(self, text, "blockNumber")
    }
    fn chain_id(&self, text: String) -> RpcResult<String> {
        reply(self, text, "chainId")
    }
    fn gas_price(&self, text: String) -> RpcResult<String> {
        reply(self, text, "gasPrice")
    }
    fn get_balance(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getBalance")
    }
    fn get_code(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getCode")
    }
    fn get_storage_at(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getStorageAt")
    }
    fn get_transaction_count(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getTransactionCount")
    }
    fn max_priority_fee_per_gas(&self, text: String) -> RpcResult<String> {
        reply(self, text, "maxPriorityFeePerGas")
    }
    fn syncing(&self, text: String) -> RpcResult<String> {
        reply(self, text, "syncing")
    }
    fn big_block_gas_price(&self, text: String) -> RpcResult<String> {
        reply(self, text, "bigBlockGasPrice")
    }
    fn using_big_blocks(&self, text: String) -> RpcResult<String> {
        reply(self, text, "usingBigBlocks")
    }
    async fn call(&self, text: String) -> RpcResult<String> {
        reply(self, text, "call")
    }
    async fn estimate_gas(&self, text: String) -> RpcResult<String> {
        reply(self, text, "estimateGas")
    }
    async fn fee_history(&self, text: String) -> RpcResult<String> {
        reply(self, text, "feeHistory")
    }
    async fn get_block_by_hash(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getBlockByHash")
    }
    async fn get_block_by_number(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getBlockByNumber")
    }
    async fn get_block_receipts(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getBlockReceipts")
    }
    async fn get_block_transaction_count_by_hash(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getBlockTransactionCountByHash")
    }
    async fn get_block_transaction_count_by_number(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getBlockTransactionCountByNumber")
    }
    async fn get_logs(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getLogs")
    }
    async fn get_transaction_by_block_hash_and_index(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getTransactionByBlockHashAndIndex")
    }
    async fn get_transaction_by_block_number_and_index(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getTransactionByBlockNumberAndIndex")
    }
    async fn get_transaction_by_hash(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getTransactionByHash")
    }
    async fn get_transaction_receipt(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getTransactionReceipt")
    }
    async fn get_system_txs_by_block_hash(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getSystemTxsByBlockHash")
    }
    async fn get_system_txs_by_block_number(&self, text: String) -> RpcResult<String> {
        reply(self, text, "getSystemTxsByBlockNumber")
    }
}
#[inline(never)]
fn reply(eth: &Eth, text: String, name: &str) -> RpcResult<String> {
    black_box((&eth.store.0, &eth.config, &eth.calls, &eth.limits));
    Ok(format!("{} {name} {text}", eth.chain))
}

ballast!(0 1 2 3 4 5 6 7);
