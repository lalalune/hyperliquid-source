use alloy_rpc_types_eth::{Block, FeeHistory, Log, Transaction, TransactionReceipt};
use jsonrpsee_core::server::{MethodResponse, ResponsePayload};
use jsonrpsee_types::Id;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn r<T: serde::de::DeserializeOwned + serde::Serialize + Clone + 'static>(b: &[u8]) {
    let t: Option<T> = serde_json::from_slice(b).unwrap();
    let m = MethodResponse::response(Id::Number(1), ResponsePayload::success(t), 100);
    println!("{}", m.as_json());
}
fn main() {
    let b = std::fs::read("x").unwrap();
    r::<Block>(&b);
    r::<Transaction>(&b);
    r::<TransactionReceipt>(&b);
    r::<Vec<TransactionReceipt>>(&b);
    r::<Vec<Log>>(&b);
    r::<FeeHistory>(&b);
}
