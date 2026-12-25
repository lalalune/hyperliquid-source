//! jsonrpsee method responses for the result types of the Ethereum JSON-RPC methods.
use alloy_primitives::{Bytes, B256, U256, U64};
use alloy_rpc_types_eth::{Block, FeeHistory, Log, Transaction, TransactionReceipt};
use jsonrpsee_core::RpcResult;
use jsonrpsee_core::server::RpcModule;
/// What the methods answer from.
pub struct State { pub balance: U256, pub code: Bytes, pub block: Block, pub receipts: Vec<TransactionReceipt>, pub transactions: Vec<Transaction>, pub logs: Vec<Log>, pub fees: FeeHistory }
pub fn module(s: State) -> RpcModule<State> {
    let mut m = RpcModule::new(s);
    m.register_method("eth_chainId", |_, s, _| RpcResult::Ok(U64::from(s.logs.len()))).unwrap();
    m.register_method("eth_gasPrice", |_, s, _| RpcResult::Ok(s.balance)).unwrap();
    m.register_method("eth_syncing", |_, s, _| RpcResult::Ok(s.logs.is_empty())).unwrap();
    m.register_method("eth_getCode", |_, s, _| RpcResult::Ok(s.code.clone())).unwrap();
    m.register_method("eth_version", |_, s, _| RpcResult::Ok(s.balance.to_string())).unwrap();
    m.register_method("eth_getStorageAt", |_, s, _| RpcResult::Ok(B256::from(s.balance))).unwrap();
    m.register_async_method("eth_getBalance", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok(s.balance + U256::from(h)) }).unwrap();
    m.register_async_method("eth_getBlockByNumber", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.block.clone())) }).unwrap();
    m.register_async_method("eth_getTransactionReceipt", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok(s.receipts.get(h.to::<usize>()).cloned()) }).unwrap();
    m.register_async_method("eth_getBlockReceipts", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.receipts.clone())) }).unwrap();
    m.register_async_method("eth_getTransactionByHash", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok(s.transactions.get(h.to::<usize>()).cloned()) }).unwrap();
    m.register_async_method("eth_getSystemTxsByBlockNumber", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.transactions.clone())) }).unwrap();
    m.register_async_method("eth_getLogs", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok({ let mut l = s.logs.clone(); l.truncate(h.to()); l }) }).unwrap();
    m.register_async_method("eth_feeHistory", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok({ let mut f = s.fees.clone(); f.oldest_block = h.to(); f }) }).unwrap();
    blocks::add(&mut m);
    m
}
/// An I/O error behind a vtable, as every caller of the server's bind function keeps it.
pub mod io { pub fn boxed(e: std::io::Error) -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) } }
pub fn names(v: &mut Vec<String>, s: String) { if v.contains(&s) { drop(s) } else { v.push(s) } }
/// The same results under a second set of names.
pub mod blocks {
    use super::*;
    pub fn add(m: &mut RpcModule<State>) {
        m.register_method("evm_chainId", |_, s, _| RpcResult::Ok(U64::from(s.logs.len()))).unwrap();
        m.register_method("evm_gasPrice", |_, s, _| RpcResult::Ok(s.balance)).unwrap();
        m.register_method("evm_syncing", |_, s, _| RpcResult::Ok(s.logs.is_empty())).unwrap();
        m.register_method("evm_getCode", |_, s, _| RpcResult::Ok(s.code.clone())).unwrap();
        m.register_method("evm_version", |_, s, _| RpcResult::Ok(s.balance.to_string())).unwrap();
        m.register_method("evm_getStorageAt", |_, s, _| RpcResult::Ok(B256::from(s.balance))).unwrap();
        m.register_async_method("evm_getBalance", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok(s.balance + U256::from(h)) }).unwrap();
        m.register_async_method("evm_getBlockByNumber", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.block.clone())) }).unwrap();
        m.register_async_method("evm_getTransactionReceipt", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok(s.receipts.get(h.to::<usize>()).cloned()) }).unwrap();
        m.register_async_method("evm_getBlockReceipts", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.receipts.clone())) }).unwrap();
        m.register_async_method("evm_getTransactionByHash", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok(s.transactions.get(h.to::<usize>()).cloned()) }).unwrap();
        m.register_async_method("evm_getSystemTxsByBlockNumber", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.transactions.clone())) }).unwrap();
        m.register_async_method("evm_getLogs", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok({ let mut l = s.logs.clone(); l.truncate(h.to()); l }) }).unwrap();
        m.register_async_method("evm_feeHistory", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok({ let mut f = s.fees.clone(); f.oldest_block = h.to(); f }) }).unwrap();
    }
}
/// Responses for requests that are refused before a method runs.
pub mod refuse {
    use jsonrpsee_core::server::MethodResponse;
    use jsonrpsee_types::{ErrorCode, ErrorObjectOwned, Id};
    /// Request errors of the server; the text and code depend on the kind.
    pub enum RpcError { Unsupported(String), Range { from: u64, to: u64 }, Params(String, i32), Busy }
    impl From<RpcError> for ErrorObjectOwned {
        fn from(e: RpcError) -> Self {
            match e {
                RpcError::Unsupported(m) => ErrorObjectOwned::owned(-32601, format!("{m} is not supported"), None::<()>),
                RpcError::Range { from, to } => ErrorObjectOwned::owned(-32602, format!("range {from} to {to} is too large"), Some([from, to])),
                RpcError::Params(m, c) => ErrorObjectOwned::owned(c, m, None::<()>),
                RpcError::Busy => ErrorCode::ServerIsBusy.into(),
            }
        }
    }
    pub fn request(id: Id, e: RpcError) -> MethodResponse { MethodResponse::error(id, e) }
    pub fn code(id: Id, code: ErrorCode) -> MethodResponse { MethodResponse::error(id, code) }
    pub fn object(id: Id, e: ErrorObjectOwned) -> MethodResponse { MethodResponse::error(id, e) }
}

// The functions below take no part in the comparison. rustc merges the smallest codegen units first; with these the
// unit of jsonrpsee's MethodResponse also gets alloc's Vec and RawVec drops, as in the node (see README.md).
pub fn s0(v: &mut [[u8; 3]]) { v.sort(); }
pub fn s1(v: &mut [[u8; 4]]) { v.sort(); }
pub fn s2(v: &mut [[u8; 5]]) { v.sort(); }
pub fn s3(v: &mut [[u8; 6]]) { v.sort(); }
pub fn s4(v: &mut [[u8; 7]]) { v.sort(); }
pub fn s5(v: &mut [[u8; 8]]) { v.sort(); }
pub fn s6(v: &mut [[u8; 9]]) { v.sort(); }
pub fn s7(v: &mut [[u8; 10]]) { v.sort(); }
pub fn s8(v: &mut [[u8; 11]]) { v.sort(); }
pub fn s9(v: &mut [[u8; 12]]) { v.sort(); }
pub fn s10(v: &mut [[u8; 13]]) { v.sort(); }
pub fn s11(v: &mut [[u8; 14]]) { v.sort(); }
pub fn s12(v: &mut [[u8; 15]]) { v.sort(); }
pub fn s13(v: &mut [[u8; 16]]) { v.sort(); }
pub fn s14(v: &mut [[u8; 17]]) { v.sort(); }
pub fn s15(v: &mut [[u8; 18]]) { v.sort(); }
pub fn s16(v: &mut [[u8; 19]]) { v.sort(); }
pub fn s17(v: &mut [[u8; 20]]) { v.sort(); }
pub fn s18(v: &mut [[u8; 21]]) { v.sort(); }
pub fn s19(v: &mut [[u8; 22]]) { v.sort(); }
pub fn s20(v: &mut [[u8; 23]]) { v.sort(); }
pub fn s21(v: &mut [[u8; 24]]) { v.sort(); }
pub fn s22(v: &mut [[u8; 25]]) { v.sort(); }
pub fn s23(v: &mut [[u8; 26]]) { v.sort(); }
pub fn s24(v: &mut [[u8; 27]]) { v.sort(); }
pub fn s25(v: &mut [[u8; 28]]) { v.sort(); }
pub fn m0(v: &mut std::collections::BTreeMap<[u8; 3], String>, x: [u8; 3]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m1(v: &mut std::collections::BTreeMap<[u8; 4], String>, x: [u8; 4]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m2(v: &mut std::collections::BTreeMap<[u8; 5], String>, x: [u8; 5]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m3(v: &mut std::collections::BTreeMap<[u8; 6], String>, x: [u8; 6]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m4(v: &mut std::collections::BTreeMap<[u8; 7], String>, x: [u8; 7]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m5(v: &mut std::collections::BTreeMap<[u8; 8], String>, x: [u8; 8]) { v.insert(x, String::new()); v.remove(&x); }
