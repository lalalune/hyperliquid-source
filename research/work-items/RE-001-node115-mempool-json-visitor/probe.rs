//! Layout representatives adapted from RE-002-node115-evm-wire-encoders wire.rs
//! and RE-011-alt-evm-decoders node.rs (MIT). No transaction execution.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use alloy_primitives::{Address, Signature, TxKind, B256, U256};
use serde::Deserialize;
type AccessList = Vec<(Address, Vec<B256>)>;
type Bytes = Payload;
#[derive(Deserialize)]
struct Time(std::num::NonZeroI32, u32, u32);
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Deserialize)]
#[serde(from = "Vec<u8>")]
pub struct Payload(bytes::Bytes);
impl From<Vec<u8>> for Payload {
    fn from(b: Vec<u8>) -> Self {
        Self(b.into())
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxLegacyWire {
    pub chain_id: Option<u64>,
    pub nonce: u64,
    pub gas_price: u128,
    pub gas_limit: u64,
    pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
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
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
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
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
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
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxEip7702Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Bytes,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}
#[derive(Deserialize)]
pub enum TransactionWire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}
#[derive(Deserialize)]
pub struct TransactionSignedWire {
    pub signature: Signature,
    pub transaction: TransactionWire,
}
pub struct Signed<T> {
    pub tx: T,
    pub signature: Signature,
    pub hash: std::sync::OnceLock<B256>,
}
impl<T> Signed<T> {
    fn new(tx: T, signature: Signature) -> Self {
        Signed {
            tx,
            signature,
            hash: std::sync::OnceLock::new(),
        }
    }
}
#[derive(Deserialize)]
#[serde(from = "TransactionSignedWire")]
pub enum TransactionSigned {
    Legacy(Signed<TxLegacyWire>),
    Eip2930(Signed<TxEip2930Wire>),
    Eip1559(Signed<TxEip1559Wire>),
    Eip4844(Signed<TxEip4844Wire>),
    Eip7702(Signed<TxEip7702Wire>),
}
impl From<TransactionSignedWire> for TransactionSigned {
    #[inline(never)]
    fn from(w: TransactionSignedWire) -> Self {
        let g = w.signature;
        match w.transaction {
            TransactionWire::Legacy(t) => Self::Legacy(Signed::new(t, g)),
            TransactionWire::Eip2930(t) => Self::Eip2930(Signed::new(t, g)),
            TransactionWire::Eip1559(t) => Self::Eip1559(Signed::new(t, g)),
            TransactionWire::Eip4844(t) => Self::Eip4844(Signed::new(t, g)),
            TransactionWire::Eip7702(t) => Self::Eip7702(Signed::new(t, g)),
        }
    }
}
type Row = (Time, TransactionSigned);
const _: [(); 352] = [(); size_of::<Row>()];
pub fn exercise(bytes: &[u8]) {
    std::hint::black_box(std::ptr::drop_in_place::<Vec<TransactionSigned>> as *const ());
    drop(std::hint::black_box(serde_json::from_slice::<Vec<Row>>(
        bytes,
    )));
}
