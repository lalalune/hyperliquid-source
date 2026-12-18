//! Public length and hash functions for two transaction types.
use alloy_consensus::{transaction::{RlpEcdsaEncodableTx, TxHashable}, TxEip4844, TxEip7702};
use alloy_primitives::{Signature, TxHash};

macro_rules! probes {
    ($t:ty, $len:ident, $rlp:ident, $hashed:ident) => {
        #[no_mangle]
        pub static $len: fn(&$t,&Signature)->usize = <$t as RlpEcdsaEncodableTx>::eip2718_encoded_length;
        #[no_mangle]
        pub static $rlp: fn(&$t,&Signature)->usize = <$t as RlpEcdsaEncodableTx>::rlp_encoded_length_with_signature;
        #[no_mangle]
        pub static $hashed: fn(&$t,&Signature)->TxHash = <$t as TxHashable<Signature>>::tx_hash;
    };
}

probes!(TxEip4844,BLOB,RLP_BLOB,HASH_BLOB);
probes!(TxEip7702,AUTH,RLP_AUTH,HASH_AUTH);
