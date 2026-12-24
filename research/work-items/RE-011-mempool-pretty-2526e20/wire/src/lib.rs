//! The reth-1.1.5-shaped signed transaction that the node writes, and the node-side envelope.
use alloy_consensus::{EthereumTxEnvelope, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_primitives::Signature;
use serde::Serialize;

#[derive(Serialize)]
pub enum Transaction {
    Legacy(TxLegacy),
    Eip2930(TxEip2930),
    Eip1559(TxEip1559),
    Eip4844(TxEip4844),
    Eip7702(TxEip7702),
}
#[derive(Serialize)]
pub struct TransactionSigned {
    pub signature: Signature,
    pub transaction: Transaction,
}
/// The node's own signed transaction; serialized through the reth form.
#[derive(Clone, Serialize)]
#[serde(into = "TransactionSigned")]
pub struct Signed(pub EthereumTxEnvelope<TxEip4844>);
impl From<Signed> for TransactionSigned {
    fn from(v: Signed) -> Self {
        macro_rules! split { ($($v:ident)*) => { match v.0 { $(EthereumTxEnvelope::$v(t) => {
            let (tx, signature, _) = t.into_parts();
            Self { signature, transaction: Transaction::$v(tx) }
        })* } } }
        split!(Legacy Eip2930 Eip1559 Eip4844 Eip7702)
    }
}
