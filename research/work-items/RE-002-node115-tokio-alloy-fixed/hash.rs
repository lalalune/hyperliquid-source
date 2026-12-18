//! Public Tx hash entries in independently compiled consumers.
use alloy_consensus::transaction::RlpEcdsaEncodableTx;
use alloy_primitives::{Signature, TxHash};

macro_rules! reference {
    ($site:ident, $name:ident, $ty:ident) => {
        #[cfg($site)]
        #[no_mangle]
        pub static $name: fn(&alloy_consensus::$ty, &Signature) -> TxHash =
            <alloy_consensus::$ty as RlpEcdsaEncodableTx>::tx_hash;
    };
}

reference!(one, ACCESS_ONE, TxEip2930);
reference!(two, DYNAMIC_TWO, TxEip1559);
reference!(three, AUTHORIZED_THREE, TxEip7702);
reference!(four, DYNAMIC_FOUR, TxEip1559);
reference!(five, ACCESS_FIVE, TxEip2930);
reference!(five, DYNAMIC_FIVE, TxEip1559);
reference!(five, BLOB_CONTROL, TxEip4844);
reference!(six, ACCESS_SIX, TxEip2930);
reference!(seven, DYNAMIC_SEVEN, TxEip1559);
