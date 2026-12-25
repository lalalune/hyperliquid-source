//! jsonrpsee method responses for several result types, reached through a method table.
use alloy_primitives::{Address, Bytes, B256, U256, U64};
use jsonrpsee_core::RpcResult;
use jsonrpsee_core::server::RpcModule;
#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt { pub hash: B256, pub from: Address, pub to: Option<Address>, pub gas_used: U64, pub logs: Vec<Bytes> }
pub struct State { pub balance: U256, pub code: Bytes, pub receipts: Vec<Receipt> }
pub fn module(s: State) -> RpcModule<State> {
    let mut m = RpcModule::new(s);
    m.register_method("eth_chainId", |_, _, _| RpcResult::Ok(U64::from(999))).unwrap();
    m.register_method("eth_gasPrice", |_, s, _| RpcResult::Ok(s.balance)).unwrap();
    m.register_method("eth_maxPriorityFeePerGas", |_, _, _| RpcResult::Ok(U256::ZERO)).unwrap();
    m.register_method("eth_getCode", |p, s, _| { let _: Address = p.one()?; RpcResult::Ok(s.code.clone()) }).unwrap();
    m.register_async_method("eth_getBalance", |p, s, _| async move { let _: Address = p.one()?; RpcResult::Ok(s.balance) }).unwrap();
    m.register_method("eth_syncing", |_, _, _| RpcResult::Ok(false)).unwrap();
    m.register_method("net_version", |_, s, _| RpcResult::Ok(s.balance.to_string())).unwrap();
    m.register_method("eth_getStorageAt", |p, s, _| { let (_a, k): (Address, U256) = p.parse()?; RpcResult::Ok(B256::from(k + s.balance)) }).unwrap();
    m.register_async_method("eth_getTransactionReceipt", |p, s, _| async move { let h: B256 = p.one()?; RpcResult::Ok(s.receipts.iter().find(|r| r.hash == h).cloned()) }).unwrap();
    m.register_async_method("eth_getBlockReceipts", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.receipts.clone())) }).unwrap();
    m.register_async_method("eth_accounts", |_, s, _| async move { RpcResult::Ok(s.receipts.iter().map(|r| r.from).collect::<Vec<_>>()) }).unwrap();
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
    m.register_method("evm_chainId", |_, _, _| RpcResult::Ok(U64::from(999))).unwrap();
    m.register_method("evm_gasPrice", |_, s, _| RpcResult::Ok(s.balance)).unwrap();
    m.register_method("evm_maxPriorityFeePerGas", |_, _, _| RpcResult::Ok(U256::ZERO)).unwrap();
    m.register_method("evm_getCode", |p, s, _| { let _: Address = p.one()?; RpcResult::Ok(s.code.clone()) }).unwrap();
    m.register_async_method("evm_getBalance", |p, s, _| async move { let _: Address = p.one()?; RpcResult::Ok(s.balance) }).unwrap();
    m.register_method("evm_syncing", |_, _, _| RpcResult::Ok(false)).unwrap();
    m.register_method("evm_net_version", |_, s, _| RpcResult::Ok(s.balance.to_string())).unwrap();
    m.register_method("evm_getStorageAt", |p, s, _| { let (_a, k): (Address, U256) = p.parse()?; RpcResult::Ok(B256::from(k + s.balance)) }).unwrap();
    m.register_async_method("evm_getTransactionReceipt", |p, s, _| async move { let h: B256 = p.one()?; RpcResult::Ok(s.receipts.iter().find(|r| r.hash == h).cloned()) }).unwrap();
    m.register_async_method("evm_getBlockReceipts", |p, s, _| async move { let h: U64 = p.one()?; RpcResult::Ok((!h.is_zero()).then(|| s.receipts.clone())) }).unwrap();
    m.register_async_method("evm_accounts", |_, s, _| async move { RpcResult::Ok(s.receipts.iter().map(|r| r.from).collect::<Vec<_>>()) }).unwrap();
}
}

// The functions below take no part in the comparison. They only change which small codegen units rustc merges.
pub fn s0(v: &mut [[u8; 3]]) { v.sort(); }
pub fn s1(v: &mut [[u8; 4]]) { v.sort(); }
pub fn s2(v: &mut [[u8; 5]]) { v.sort(); }
pub fn s3(v: &mut [[u8; 6]]) { v.sort(); }
pub fn m0(v: &mut std::collections::BTreeMap<[u8; 3], String>, x: [u8; 3]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m1(v: &mut std::collections::BTreeMap<[u8; 4], String>, x: [u8; 4]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m2(v: &mut std::collections::BTreeMap<[u8; 5], String>, x: [u8; 5]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m3(v: &mut std::collections::BTreeMap<[u8; 6], String>, x: [u8; 6]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m4(v: &mut std::collections::BTreeMap<[u8; 7], String>, x: [u8; 7]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m5(v: &mut std::collections::BTreeMap<[u8; 8], String>, x: [u8; 8]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m6(v: &mut std::collections::BTreeMap<[u8; 9], String>, x: [u8; 9]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m7(v: &mut std::collections::BTreeMap<[u8; 10], String>, x: [u8; 10]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m8(v: &mut std::collections::BTreeMap<[u8; 11], String>, x: [u8; 11]) { v.insert(x, String::new()); v.remove(&x); }
pub fn m9(v: &mut std::collections::BTreeMap<[u8; 12], String>, x: [u8; 12]) { v.insert(x, String::new()); v.remove(&x); }
