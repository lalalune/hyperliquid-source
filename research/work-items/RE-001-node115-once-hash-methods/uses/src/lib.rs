// Compile-only users of the two transaction hash entry points.
use alloy_consensus::{transaction::RlpEcdsaEncodableTx, Signed, TxEip1559, TxEip2930, TxEip4844};
use std::hint::black_box;
macro_rules! retain {
    ($name:ident, $tx:ty) => {
        #[inline(never)]
        fn $name(s: &Signed<$tx>, tag: u8) {
            black_box(s.hash());
            black_box(s.tx().tx_hash_with_type(s.signature(), tag));
        }
    };
}
retain!(access, TxEip2930);
retain!(dynamic, TxEip1559);
retain!(blob, TxEip4844);

pub fn run() {
    black_box(envelope as *const ());
    black_box(access as *const ());
    black_box(dynamic as *const ());
    black_box(blob as *const ());
}

type Envelope = alloy_consensus::EthereumTypedTransaction<TxEip4844>;
#[inline(never)]
fn envelope(s: &Signed<Envelope>, tag: u8) {
    black_box(s.tx().tx_hash_with_type(s.signature(), tag));
    black_box(s.hash());
}
