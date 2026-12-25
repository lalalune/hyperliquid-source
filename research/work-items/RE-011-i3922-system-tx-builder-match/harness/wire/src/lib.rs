//! Row types and conversions that live outside the builder's crate. MIT.
#![forbid(unsafe_code)]
use alloy_consensus::{
    transaction::Recovered, EthereumTxEnvelope, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702,
    TxEnvelope, TxLegacy,
};
use alloy_primitives::{Address, Log, Signature};
use alloy_rpc_types_eth::Transaction;

pub enum TransactionWire {
    Legacy(TxLegacy),
    Eip2930(TxEip2930),
    Eip1559(TxEip1559),
    Eip4844(TxEip4844),
    Eip7702(TxEip7702),
}

pub struct TransactionSignedWire {
    pub signature: Signature,
    pub transaction: TransactionWire,
}

pub type TransactionSigned = EthereumTxEnvelope<TxEip4844>;

/// Stand-in for the registered conversion 0x176d6c0.
impl From<TransactionSignedWire> for TransactionSigned {
    #[inline(never)]
    fn from(wire: TransactionSignedWire) -> Self {
        let TransactionSignedWire { signature, transaction } = wire;
        match transaction {
            TransactionWire::Legacy(tx) => Signed::new_unhashed(tx, signature).into(),
            TransactionWire::Eip2930(tx) => Signed::new_unhashed(tx, signature).into(),
            TransactionWire::Eip1559(tx) => Signed::new_unhashed(tx, signature).into(),
            TransactionWire::Eip4844(tx) => Signed::new_unhashed(tx, signature).into(),
            TransactionWire::Eip7702(tx) => Signed::new_unhashed(tx, signature).into(),
        }
    }
}

pub struct Receipt {
    pub logs: Vec<Log>,
    pub cumulative_gas_used: u64,
    pub tx_type: u8,
    pub success: bool,
}

pub struct SystemTx {
    pub tx: TransactionWire,
    pub receipt: Option<Receipt>,
    pub from: Option<Address>,
}

/// ThinLTO inlines this into the builder after the builder has been optimised on its own.
pub fn envelope(tx: Recovered<TransactionSigned>) -> Recovered<TxEnvelope> {
    tx.convert()
}

/// Second user of the vector's growth path.
pub fn push(out: &mut Vec<Transaction>, tx: Transaction) {
    out.push(tx)
}
