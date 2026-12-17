#![forbid(unsafe_code)]
#![allow(dead_code)]

use rate::lock_id::LockId;
use std::hint::black_box;

#[repr(C)]
pub struct LockHolder {
    pub hdr: [u64; 2],
    pub inner: [u8; 0x130],
    pub lock_id: LockId,
}

#[repr(C)]
pub struct EvmRpc {
    pub pad: [u8; 0x3d8],
    pub state: &'static LockHolder,
}

#[repr(u64)]
pub enum ReadSite {
    Named(&'static str) = 0,
    Other(&'static str) = 1,
}

pub enum RpcErr56 {
    V0([u64; 6]),
    V1([u64; 6]),
    V2([u64; 6]),
}

impl Default for RpcErr56 {
    fn default() -> Self {
        Self::V0([0; 6])
    }
}

pub struct Addr20(pub [u8; 20]);
pub struct Slot32(pub [u8; 32]);

#[inline(never)]
fn payload_u64_2(inner: &[u8; 0x130], tag: &ReadSite) -> u64 {
    black_box((inner, tag));
    if std::thread::panicking() {
        panic!();
    }
    black_box(0u64)
}

#[inline(never)]
fn payload_u64_3(inner: &[u8; 0x130], arg: &Addr20, tag: &ReadSite) -> u64 {
    black_box((inner, arg, tag));
    if std::thread::panicking() {
        panic!();
    }
    black_box(0u64)
}

#[inline(never)]
fn payload_bool_3(inner: &[u8; 0x130], arg: &Addr20, tag: &ReadSite) -> bool {
    black_box((inner, arg, tag));
    if std::thread::panicking() {
        panic!();
    }
    black_box(false)
}

#[inline(never)]
fn payload_u256_3(inner: &[u8; 0x130], arg: &Addr20, tag: &ReadSite) -> [u64; 4] {
    black_box((inner, arg, tag));
    if std::thread::panicking() {
        panic!();
    }
    black_box([0u64; 4])
}

#[inline(never)]
fn payload_u256_4(inner: &[u8; 0x130], arg1: &Addr20, arg2: &Slot32, tag: &ReadSite) -> [u64; 4] {
    black_box((inner, arg1, arg2, tag));
    if std::thread::panicking() {
        panic!();
    }
    black_box([0u64; 4])
}
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
//
#[inline(always)]
fn with_scoped_direct<R>(holder: &LockHolder, f: impl FnOnce() -> R) -> R {
    holder.lock_id.worker_scope(f, false, || rayon_core::current_thread_index().is_some())
}

#[inline(never)]
pub fn eth_latest_block_number(holder: &LockHolder) -> u64 {
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_latestBlockNumber");
    with_scoped_direct(holder, #[inline(never)] || payload_u64_2(inner, &tag))
}

#[inline(never)]
pub fn eth_block_number(rpc: &EvmRpc) -> Result<u64, RpcErr56> {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_blockNumber");
    Ok(with_scoped_direct(holder, #[inline(never)] || payload_u64_2(inner, &tag)))
}

#[inline(never)]
pub fn eth_big_block_gas_price(rpc: &EvmRpc) -> Result<u64, RpcErr56> {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_bigBlockGasPrice");
    Ok(with_scoped_direct(holder, #[inline(never)] || payload_u64_2(inner, &tag)))
}

#[inline(never)]
pub fn eth_gas_price(rpc: &EvmRpc) -> Result<u64, RpcErr56> {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_gasPrice");
    Ok(with_scoped_direct(holder, #[inline(never)] || payload_u64_2(inner, &tag)))
}

#[inline(never)]
pub fn eth_using_big_blocks(rpc: &EvmRpc, addr: &Addr20) -> bool {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_usingBigBlocks");
    with_scoped_direct(holder, #[inline(never)] || payload_bool_3(inner, addr, &tag))
}

#[inline(never)]
pub fn eth_transaction_count(rpc: &EvmRpc, addr: &Addr20) -> Result<u64, RpcErr56> {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_transactionCount");
    Ok(with_scoped_direct(holder, #[inline(never)] || payload_u64_3(inner, addr, &tag)))
}

#[inline(never)]
pub fn eth_balance(rpc: &EvmRpc, addr: &Addr20) -> Result<[u64; 4], RpcErr56> {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_balance");
    Ok(with_scoped_direct(holder, #[inline(never)] || payload_u256_3(inner, addr, &tag)))
}

#[inline(never)]
pub fn eth_get_code(rpc: &EvmRpc, addr: &Addr20) -> Result<[u64; 4], RpcErr56> {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_getCode");
    Ok(with_scoped_direct(holder, #[inline(never)] || payload_u256_3(inner, addr, &tag)))
}

#[inline(never)]
pub fn eth_get_storage_at(rpc: &EvmRpc, addr: &Addr20, slot: &Slot32) -> Result<[u64; 4], RpcErr56> {
    let holder = rpc.state;
    let inner = &holder.inner;
    let tag = ReadSite::Named("eth_getStorageAt");
    Ok(with_scoped_direct(holder, #[inline(never)] || payload_u256_4(inner, addr, slot, &tag)))
}

