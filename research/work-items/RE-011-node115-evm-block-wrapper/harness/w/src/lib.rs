#![forbid(unsafe_code)]
use alloy_primitives::{Address, Bytes, B256, U256};
use serde::Serialize;
use std::hint::black_box;

#[derive(Clone)]
pub struct NodeBlock { pub data: Bytes, pub txs: Vec<u64>, pub words: [u64; 104] }
#[derive(Clone)]
pub struct NodeTx { pub gas: u128, pub input: Bytes, pub words: [u64; 22] }

#[derive(Serialize)]
#[repr(C)]
pub struct HeaderWire { pub head: [u64; 8], pub extra: Bytes, pub words: [u64; 32], pub more: [u64; 32], pub tail: [u64; 24] }
#[derive(Serialize)]
pub struct BodyWire { pub transactions: Vec<TxWire>, pub ommers: Vec<HeaderWire>, pub withdrawals: Option<Vec<u64>> }
#[derive(Serialize)]
#[repr(C)]
pub struct SealedBlockWire { pub header: HeaderWire, pub body: BodyWire }
#[derive(Serialize)]
pub struct LegacyWire { pub nonce: u64, pub to: Option<Address>, pub value: U256, pub input: Bytes }
#[derive(Serialize)]
pub struct ListWire { pub nonce: u64, pub gas: u64, pub to: Option<Address>, pub value: U256, pub input: Bytes }
#[derive(Serialize)]
pub enum TxWire { Legacy(LegacyWire), Eip2930(ListWire) }

impl From<NodeBlock> for SealedBlockWire {
    #[inline(never)]
    fn from(b: NodeBlock) -> Self { black_box(b); black_box(None::<SealedBlockWire>).unwrap() }
}
impl From<NodeTx> for TxWire {
    #[inline(never)]
    fn from(b: NodeTx) -> Self { black_box(b); black_box(None::<TxWire>).unwrap() }
}
