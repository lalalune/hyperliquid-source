use crate::bound::Both;
use alloy_consensus::{
    transaction::{Recovered, TxEip4844Variant, TxEip4844WithSidecar},
    Block, BlockBody, EthereumReceipt, EthereumTxEnvelope, EthereumTypedTransaction, Header, Receipt,
    ReceiptEnvelope, ReceiptWithBloom, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxEnvelope,
    TxLegacy,
};
use alloy_eips::{
    eip2930::{AccessList, AccessListItem},
    eip4895::{Withdrawal, Withdrawals},
    eip7702::{Authorization, SignedAuthorization},
    BlockId, BlockNumberOrTag,
};
use alloy_primitives::{Address, Bloom, Bytes, Log, LogData, Sealed, Signature, TxKind, B256, U256};

/// Every value alone and inside the containers an archive record uses.
fn forms<T: Both>() {
    both::<T>();
    both::<Vec<T>>();
    both::<Option<T>>();
    both::<(T, u64)>();
}

pub fn run() {
    macro_rules! cases { ($($t:ty),* $(,)?) => { $(forms::<$t>();)* }; }
    cases!(
        Header, AccessList, AccessListItem,
        Authorization, SignedAuthorization, Withdrawal, Withdrawals, Log, LogData, Receipt, Signature,
        TxKind, Address, B256, U256, Bytes, Bloom, BlockId, BlockNumberOrTag,
    );
    #[cfg(not(feature = "notx"))]
    cases!(TxLegacy, TxEip2930, TxEip1559, TxEip4844, TxEip7702);
    // Tagged and flattened wrappers call the same field matchers again through buffered content.
    #[cfg(all(feature = "wrapped", not(feature = "notx")))]
    cases!(
        Sealed<Header>, Block<TxEnvelope>, BlockBody<TxEnvelope>, Block<EthereumTxEnvelope<TxEip4844>>,
        BlockBody<EthereumTxEnvelope<TxEip4844>>, BlockBody<Signed<TxLegacy>>, TxEip4844Variant,
        TxEip4844WithSidecar, Signed<TxLegacy>, Signed<TxEip2930>, Signed<TxEip1559>, Signed<TxEip4844>,
        Signed<TxEip7702>, Signed<TxEip4844Variant>, TxEnvelope, EthereumTxEnvelope<TxEip4844>,
        EthereumTypedTransaction<TxEip4844>, EthereumTypedTransaction<TxEip4844Variant>,
        Recovered<TxEnvelope>, ReceiptWithBloom, ReceiptEnvelope, EthereumReceipt,
    );
}
