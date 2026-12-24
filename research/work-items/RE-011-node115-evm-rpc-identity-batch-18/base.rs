use alloy_consensus::{EthereumTxEnvelope, EthereumTypedTransaction, TxEip4844};
use alloy_primitives::Signature;
use alloy_rpc_types_eth::{Transaction, TransactionInfo};
use alloy_consensus::transaction::Recovered;
use std::hint::black_box;
pub type Signed = EthereumTxEnvelope<TxEip4844>;
pub type Typed = EthereumTypedTransaction<TxEip4844>;
#[repr(C)]
pub struct Wire<T> { pub tx: T, pub signature: Signature }
#[inline(never)]
pub fn convert<T>(w: Wire<T>) -> Signed where Signed: From<(T, Signature)> { Signed::from((w.tx, w.signature)) }
#[inline(never)]
pub fn rows(v: &mut Vec<Transaction>, t: Transaction) { v.push(t) }
pub fn entry() { black_box((rows as fn(_, _), convert::<Typed> as fn(_) -> _)); }
pub fn rpc(tx: Recovered<Signed>, info: TransactionInfo) -> Transaction { Transaction::from_transaction(tx.convert(), info) }
