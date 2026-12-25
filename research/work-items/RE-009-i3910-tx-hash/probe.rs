//! RE-009 #3910. Emit the actual archive type's public methods, never execute any probe.
#![forbid(unsafe_code)]
use alloy_consensus::{
    transaction::RlpEcdsaEncodableTx, TxEip1559, TxEip2930, TxEip4844, TxEip7702,
};
use alloy_primitives::B256;
use node115_archive_block::checked::SignedTransaction;

const _: () = assert!(size_of::<SignedTransaction>() == 336);

pub type HashRef = fn(&SignedTransaction) -> &B256;

#[used]
pub static LOOKUP: [HashRef; 2] = [SignedTransaction::tx_hash, SignedTransaction::hash];

// Keep the typed hash functions callable separately, as in the envelope probe.
#[used]
pub static RETAIN: fn() = retain;
pub fn retain() {
    std::hint::black_box([
        TxEip2930::tx_hash as *const (),
        TxEip1559::tx_hash as *const (),
        TxEip4844::tx_hash as *const (),
        TxEip7702::tx_hash as *const (),
    ]);
}

// Expose the uninitialized state and its exact offset independently per arm.
macro_rules! fresh {
    ($name:ident, $slot:ident, $variant:ident, $tx:ty) => {
        #[used]
        pub static $slot: fn($tx, alloy_primitives::Signature) -> SignedTransaction = $name;
        pub fn $name(tx: $tx, signature: alloy_primitives::Signature) -> SignedTransaction {
            SignedTransaction::$variant(alloy_consensus::Signed::new_unhashed(tx, signature))
        }
    };
}
fresh!(fresh0, FRESH0, Legacy, alloy_consensus::TxLegacy);
fresh!(fresh1, FRESH1, Eip2930, TxEip2930);
fresh!(fresh2, FRESH2, Eip1559, TxEip1559);
fresh!(fresh3, FRESH3, Eip4844, TxEip4844);
fresh!(fresh4, FRESH4, Eip7702, TxEip7702);

