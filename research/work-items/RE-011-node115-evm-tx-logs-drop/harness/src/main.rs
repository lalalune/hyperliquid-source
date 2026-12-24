// MIT. Node #115 0x43566c0: drop glue of a wire transaction together with its optional logs.
// Only types and drops are modelled; field order in memory is chosen by rustc.
#[cfg(feature = "run")]
mod counting;
#[cfg(not(feature = "run"))]
mod jem_shim;

use alloy_primitives::{Address, Bytes, Log, B256, U256};
use std::hint::black_box;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

pub struct AuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}

pub enum TxKind {
    Create,
    Call(Address),
}
pub struct AccessListItem {
    pub address: Address,
    pub storage_keys: Vec<B256>,
}
type AccessList = Vec<AccessListItem>;
pub struct TxLegacyWire {
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}

pub struct TxEip2930Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

pub struct TxEip1559Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}

pub struct TxEip4844Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}

pub struct TxEip7702<A> {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<A>,
    pub input: Bytes,
}

type TxEip7702Wire = TxEip7702<AuthorizationWire>;
pub enum TransactionWire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}

pub struct TxLogs {
    pub tx: TransactionWire,
    pub logs: Option<Vec<Log>>,
}

// Several users of each drop keep the glue out of line, as in the node.
#[inline(never)]
fn drop_boxed(x: Box<TxLogs>) {
    drop(black_box(x));
}
#[inline(never)]
fn drop_logs(x: Option<Vec<Log>>) {
    drop(black_box(x));
}
#[inline(never)]
fn drop_logs_counted(x: Option<Vec<Log>>, n: &mut u64) {
    *n += 1;
    drop(black_box(x));
    *n += 1;
}
#[inline(never)]
fn drop_value(x: TxLogs) {
    drop(black_box(x));
}

fn main() {
    black_box(drop_boxed as fn(Box<TxLogs>));
    black_box(drop_logs as fn(Option<Vec<Log>>));
    black_box(drop_logs_counted as fn(Option<Vec<Log>>, &mut u64));
    black_box(drop_value as fn(TxLogs));
    #[cfg(feature = "run")]
    counting::check();
}
