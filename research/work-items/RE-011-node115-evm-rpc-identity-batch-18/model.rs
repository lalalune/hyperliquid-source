#![allow(dead_code)]
use alloy_consensus::{EthereumTxEnvelope, EthereumTypedTransaction, Header, Transaction as _, TxEip4844, TxEnvelope};
use alloy_consensus::transaction::Recovered;
use alloy_primitives::{address, Address, Log, Signature, TxKind, B256, U256};
use alloy_rpc_types_eth::{Transaction, TransactionInfo};
use once_cell::sync::OnceCell;
use std::{hint::black_box, sync::Arc};
pub use base::{rpc, convert, Signed, Typed, Wire};
pub struct W30([u64; 6]);
pub struct Body { pub transactions: Vec<Signed>, pub ommers: Vec<Header>, pub withdrawals: Option<Vec<W30>> }
#[repr(C)]
pub struct Block { pub header: Header, pub hash: OnceCell<B256>, pub body: Body }
impl Block { #[inline] pub fn hash(&self) -> B256 { *self.hash.get_or_init(|| self.header.hash_slow()) } }
pub struct Receipt { pub logs: Vec<Log>, pub gas: u64, pub status: bool, pub kind: u8 }
pub struct System { pub tx: Typed, pub receipt: Option<Receipt>, pub from: Option<Address> }
#[repr(C)]
pub struct Client { pub state: [u64; 38], pub lock: Lock }
pub struct Lock([u64; 8]);
#[derive(Clone, Copy)]
pub enum Name { Plain(&'static str), Other(&'static str) }
const HYPE: Address = address!("2222222222222222222222222222222222222222");
#[track_caller]
#[inline(never)]
fn scoped(l: &Lock, env: (&[u64; 38], &Address, &Name), alt: bool) -> Address {
    black_box((l, &env, alt, std::panic::Location::caller()));
    if black_box(false) { panic!() }
    black_box(Address::ZERO)
}
pub trait Rows { fn system(block: Block, txs: Self, client: &Arc<Client>) -> Vec<Transaction>; fn logs_first(a: Vec<Log>, b: u64); fn logs_last(a: u64, b: Vec<Log>); fn envelope_first(a: TxEnvelope, b: u64); }
impl Rows for Vec<System> {
#[inline(never)]
fn system(block: Block, txs: Self, client: &Arc<Client>) -> Vec<Transaction> {
    let hash = block.hash();
    let number = block.header.number;
    let mut out = Vec::new();
    for (i, System { tx, from, .. }) in txs.into_iter().enumerate() {
        let tx = convert(Wire { tx, signature: Signature::new(U256::ZERO, U256::ZERO, false) });
        let to = tx.to();
        let from = from.unwrap_or_else(|| match to {
            Some(to) => if tx.input().is_empty() { HYPE } else {
                let name = Name::Plain("system_txs_by_block");
                scoped(&client.lock, (&client.state, &to, &name), false)
            },
            None => Address::ZERO,
        });
        let info = TransactionInfo { hash: Some(*tx.hash()), index: Some(i as u64), block_hash: Some(hash), block_number: Some(number), base_fee: None, block_timestamp: None };
        out.push(rpc(Recovered::new_unchecked(tx, from), info));
    }
    out
}
#[inline(never)]
fn envelope_first(a: TxEnvelope, b: u64) { black_box(b); }
#[inline(never)]
fn logs_first(a: Vec<Log>, b: u64) { black_box(b); }
#[inline(never)]
fn logs_last(a: u64, b: Vec<Log>) { assert!(black_box(a) != 0); }
}
#[inline(never)]
pub fn entry() {
    black_box((<Vec<System> as Rows>::system as fn(_, _, _) -> _, <Vec<System> as Rows>::logs_first as fn(_, _), <Vec<System> as Rows>::envelope_first as fn(_, _), <Vec<System> as Rows>::logs_last as fn(_, _), Signed::hash as fn(_) -> _, Transaction::<TxEnvelope>::from_transaction as fn(_, _) -> _));
}
